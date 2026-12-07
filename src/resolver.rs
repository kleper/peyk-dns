use crate::cache::{Cache, CacheKey, CachedEntry, Entry};
use crate::config::{Acl, FwdZone, Settings, parse_forward, parse_settings};
use crate::cookies::{CookieManager, same_client_cookie, split_cookie};
use crate::dns::{
    CLIENT_TIMEOUT, DnsName, FAIL_TTL, MAX_CNAME, MAX_DEPTH, MAX_INFLIGHT, MAX_NEG_TTL,
    MAX_NS_LOOKUPS, MAX_REFERRALS, MAX_TCP_INFLIGHT, MAX_TRIES, MAX_TTL, MAX_UDP_PAYLOAD,
    MIN_INFRA_TTL, OPT_COOKIE, OPT_EDE, Packer, QUERY_BUDGET, RC_BADCOOKIE, RC_BADVERS, RC_FORMERR,
    RC_NOERROR, RC_NOTIMP, RC_NXDOMAIN, RC_REFUSED, RC_SERVFAIL, Rr, STALE_WAIT, TCP_TIMEOUT,
    TYPE_A, TYPE_AAAA, TYPE_ANY, TYPE_CNAME, TYPE_DNAME, TYPE_DS, TYPE_HINFO, TYPE_NS, TYPE_OPT,
    TYPE_RRSIG, TYPE_SOA, UDP_TIMEOUT, accept_reply, addr_of, build_query, err_reply,
    minimised_name, must_name, parse_msg,
};
use crate::dnssec::{SecState, VCtx, Validator, Verdict, covering};
use crate::server::TlsState;
use crate::unmap_ip;
use arc_swap::ArcSwap;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::time::timeout;

#[derive(Clone, Debug)]
pub struct SrvStat {
    pub rtt: Duration,
    pub fail_until: Option<Instant>,
    pub cookie: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Part {
    pub owner: DnsName,
    pub typ: u16,
    pub e: CachedEntry,
}

#[derive(Clone, Debug, Default)]
pub struct ResolveResult {
    pub rrs: Vec<Rr>,
    pub rcode: u16,
    pub soa: Vec<Rr>,
    pub parts: Vec<Part>,
    pub sec: Verdict,
}

pub struct ReqCtx {
    pub deadline: Instant,
    pub budget: i32,
}

impl ReqCtx {
    pub fn new(timeout_dur: Duration, budget: i32) -> Self {
        Self {
            deadline: Instant::now() + timeout_dur,
            budget,
        }
    }
}

#[derive(Debug)]
enum ExchangeError {
    GiveUp,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClassifyKind {
    Lame,
    Answer,
    Negative,
    Referral,
}

struct ClassifyOut {
    kind: ClassifyKind,
    rrs: Vec<Rr>,
    next: Option<DnsName>,
    neg: Option<CachedEntry>,
    child: Option<DnsName>,
    parts: Vec<Part>,
}

pub struct Resolver {
    pub cache: Cache,
    pub fail: Cache,
    pub deleg: Cache,
    pub glue: Cache,
    pub roots: Vec<IpAddr>,
    pub port: u16,
    pub use6: bool,
    pub lab: bool,
    pub fwd: Vec<FwdZone>,
    pub fwd_to: HashMap<IpAddr, u16>,

    pub stat: Mutex<HashMap<IpAddr, SrvStat>>,
    flight: Mutex<HashMap<CacheKey, watch::Receiver<Option<ResolveResult>>>>,

    pub clients: ArcSwap<Acl>,
    pub cookies: Arc<CookieManager>,
    pub tls: Arc<TlsState>,
    pub dnssec: Option<Arc<Validator>>,

    pub udp_slots: Arc<Semaphore>,
    pub tcp_slots: Arc<Semaphore>,

    pub n_queries: AtomicU64,
    pub n_hits: AtomicU64,
    pub n_upstream: AtomicU64,
    pub n_fail: AtomicU64,
    pub n_stale: AtomicU64,
    pub n_prefetch: AtomicU64,
    pub n_min_fallback: AtomicU64,
    pub n_bad_cookie: AtomicU64,

    pub prefetch: bool,
    pub qmin: bool,

    localhost: DnsName,
    local_nx: Vec<DnsName>,
}

impl Resolver {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cache_size: usize,
        stale_secs: i64,
        roots: Vec<IpAddr>,
        port: u16,
        use6: bool,
        lab: bool,
        fwd: Vec<FwdZone>,
        fwd_to: HashMap<IpAddr, u16>,
        acl: Acl,
        cookies: Arc<CookieManager>,
        tls: Arc<TlsState>,
        dnssec: Option<Arc<Validator>>,
        prefetch: bool,
        qmin: bool,
    ) -> Arc<Self> {
        let mut local_nx = Vec::new();
        for s in [
            "invalid",
            "onion",
            "10.in-addr.arpa",
            "168.192.in-addr.arpa",
            "254.169.in-addr.arpa",
            "127.in-addr.arpa",
            "0.in-addr.arpa",
            "d.f.ip6.arpa",
            "8.e.f.ip6.arpa",
            "9.e.f.ip6.arpa",
            "a.e.f.ip6.arpa",
            "b.e.f.ip6.arpa",
        ] {
            local_nx.push(must_name(s));
        }
        for i in 16..32 {
            local_nx.push(must_name(&format!("{i}.172.in-addr.arpa")));
        }

        Arc::new(Self {
            cache: Cache::new(cache_size, stale_secs),
            fail: Cache::new((cache_size / 4).max(1), 0),
            deleg: Cache::new((cache_size / 4).max(1), 0),
            glue: Cache::new((cache_size / 4).max(1), 0),
            roots,
            port,
            use6,
            lab,
            fwd,
            fwd_to,
            stat: Mutex::new(HashMap::new()),
            flight: Mutex::new(HashMap::new()),
            clients: ArcSwap::from_pointee(acl),
            cookies,
            tls,
            dnssec,
            udp_slots: Arc::new(Semaphore::new(MAX_INFLIGHT)),
            tcp_slots: Arc::new(Semaphore::new(MAX_TCP_INFLIGHT)),
            n_queries: AtomicU64::new(0),
            n_hits: AtomicU64::new(0),
            n_upstream: AtomicU64::new(0),
            n_fail: AtomicU64::new(0),
            n_stale: AtomicU64::new(0),
            n_prefetch: AtomicU64::new(0),
            n_min_fallback: AtomicU64::new(0),
            n_bad_cookie: AtomicU64::new(0),
            prefetch,
            qmin,
            localhost: must_name("localhost"),
            local_nx,
        })
    }

    pub fn forward_for(&self, n: &DnsName) -> Option<&FwdZone> {
        self.fwd.iter().find(|f| n.is_sub(&f.zone))
    }

    fn rtt_score(s: Option<&SrvStat>, now: Instant) -> Duration {
        let Some(s) = s else {
            let mut b = [0u8; 1];
            let _ = SystemRandom::new().fill(&mut b);
            return Duration::from_millis((b[0] % 40) as u64);
        };
        if s.fail_until.is_some_and(|fu| fu > now) {
            return Duration::from_secs(10) + s.rtt;
        }
        s.rtt
    }

    pub fn order(&self, addrs: &[IpAddr]) -> Vec<IpAddr> {
        let now = Instant::now();
        let mut seen = HashSet::with_capacity(addrs.len());
        let mut scored = Vec::with_capacity(addrs.len());
        {
            let guard = self.stat.lock().unwrap();
            for &a in addrs {
                if seen.insert(a) {
                    scored.push((a, Self::rtt_score(guard.get(&a), now)));
                }
            }
        }
        scored.sort_by_key(|&(_, s)| s);
        scored.into_iter().map(|(a, _)| a).collect()
    }

    pub fn record(&self, a: IpAddr, rtt: Duration, ok: bool) {
        let mut guard = self.stat.lock().unwrap();
        if !guard.contains_key(&a) && guard.len() > 50_000 {
            guard.clear();
        }
        let s = guard.entry(a).or_insert(SrvStat {
            rtt,
            fail_until: None,
            cookie: Vec::new(),
        });
        if ok {
            s.rtt = (s.rtt * 7 + rtt) / 8;
            s.fail_until = None;
        } else {
            s.fail_until = Some(Instant::now() + Duration::from_secs(30));
        }
    }

    pub fn usable(&self, a: IpAddr) -> bool {
        let a = unmap_ip(a);
        if a.is_unspecified() || a.is_multicast() {
            return false;
        }
        if a.is_ipv6() && !self.use6 {
            return false;
        }
        if self.fwd_to.contains_key(&a) {
            return true;
        }
        self.lab || (!a.is_loopback() && !is_link_local(a))
    }

    fn cookie_opt(&self, a: IpAddr) -> (Vec<u8>, [u8; 8]) {
        let cc = self.cookies.client_cookie(a);
        let sc = {
            let guard = self.stat.lock().unwrap();
            guard.get(&a).map(|s| s.cookie.clone()).unwrap_or_default()
        };
        let mut opt = Vec::with_capacity(4 + 8 + sc.len());
        opt.extend_from_slice(&OPT_COOKIE.to_be_bytes());
        opt.extend_from_slice(&((8 + sc.len()) as u16).to_be_bytes());
        opt.extend_from_slice(&cc);
        opt.extend_from_slice(&sc);
        (opt, cc)
    }

    fn check_cookie(&self, m: &crate::dns::Message, a: IpAddr, cc: &[u8; 8]) -> bool {
        if !m.has_cookie {
            return true;
        }
        if !same_client_cookie(&m.cookie, cc) {
            return false;
        }
        let sc = &m.cookie[8..];
        if (8..=32).contains(&sc.len()) {
            let mut guard = self.stat.lock().unwrap();
            let s = guard.entry(a).or_insert(SrvStat {
                rtt: Duration::ZERO,
                fail_until: None,
                cookie: Vec::new(),
            });
            s.cookie = sc.to_vec();
        }
        true
    }

    async fn exchange(
        &self,
        rc: &mut ReqCtx,
        a: IpAddr,
        qname: &DnsName,
        qtype: u16,
    ) -> Result<crate::dns::Message, ExchangeError> {
        let mut m = self.exchange_once(rc, a, qname, qtype, true).await?;
        if m.full_rcode() == RC_BADCOOKIE {
            self.n_bad_cookie.fetch_add(1, Ordering::Relaxed);
            m = self.exchange_once(rc, a, qname, qtype, true).await?;
        }
        if m.rcode() == RC_FORMERR {
            m = self.exchange_once(rc, a, qname, qtype, false).await?;
        }
        Ok(m)
    }

    async fn exchange_once(
        &self,
        rc: &mut ReqCtx,
        a: IpAddr,
        qname: &DnsName,
        qtype: u16,
        edns: bool,
    ) -> Result<crate::dns::Message, ExchangeError> {
        let now = Instant::now();
        if rc.budget <= 0 || rc.deadline <= now {
            return Err(ExchangeError::GiveUp);
        }
        let left = rc.deadline - now;
        rc.budget -= 1;
        self.n_upstream.fetch_add(1, Ordering::Relaxed);

        let port = self.fwd_to.get(&a).copied().unwrap_or(self.port);
        let (opt, cc) = if edns {
            self.cookie_opt(a)
        } else {
            (Vec::new(), [0u8; 8])
        };
        let (mut q, id, qraw) = build_query(qname, qtype, edns, &opt, self.dnssec.is_some());
        if self.fwd_to.contains_key(&a) {
            q[2] |= 0x01; // RD bit for forward targets
        }

        let target = SocketAddr::new(a, port);
        let bind_addr: SocketAddr = if a.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        let start = Instant::now();
        let sock = match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(_) => {
                self.record(a, Duration::ZERO, false);
                return Err(ExchangeError::Failed);
            }
        };
        if sock.connect(target).await.is_err() {
            self.record(a, Duration::ZERO, false);
            return Err(ExchangeError::Failed);
        }
        if sock.send(&q).await.is_err() {
            self.record(a, Duration::ZERO, false);
            return Err(ExchangeError::Failed);
        }

        let udp_deadline = start + UDP_TIMEOUT.min(left);
        let mut buf = [0u8; 4096];
        let mut msg_opt = None;
        while msg_opt.is_none() {
            let rem = udp_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                self.record(a, Duration::ZERO, false);
                return Err(ExchangeError::Failed);
            }
            match timeout(rem, sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    if let Some(m) = accept_reply(&buf[..n], id, &qraw, qtype)
                        && (!edns || self.check_cookie(&m, a, &cc))
                    {
                        msg_opt = Some(m);
                    }
                }
                _ => {
                    self.record(a, Duration::ZERO, false);
                    return Err(ExchangeError::Failed);
                }
            }
        }
        let m = msg_opt.unwrap();
        self.record(a, start.elapsed(), true);
        if !m.is_truncated() {
            return Ok(m);
        }

        // Truncated: retry over TCP.
        let now = Instant::now();
        if rc.deadline <= now {
            return Err(ExchangeError::GiveUp);
        }
        let rem = (rc.deadline - now).min(TCP_TIMEOUT);
        let mut tc = match timeout(rem, TcpStream::connect(target)).await {
            Ok(Ok(s)) => s,
            _ => return Err(ExchangeError::Failed),
        };
        let tcp_res = timeout(rem, async {
            let len_bytes = (q.len() as u16).to_be_bytes();
            tc.write_all(&len_bytes).await.map_err(|_| ())?;
            tc.write_all(&q).await.map_err(|_| ())?;
            let mut lb = [0u8; 2];
            tc.read_exact(&mut lb).await.map_err(|_| ())?;
            let body_len = u16::from_be_bytes(lb) as usize;
            let mut body = vec![0u8; body_len];
            tc.read_exact(&mut body).await.map_err(|_| ())?;
            Ok::<Vec<u8>, ()>(body)
        })
        .await;
        let Ok(Ok(body)) = tcp_res else {
            return Err(ExchangeError::Failed);
        };
        let Some(m) = accept_reply(&body, id, &qraw, qtype) else {
            return Err(ExchangeError::Failed);
        };
        if m.is_truncated() || (edns && !self.check_cookie(&m, a, &cc)) {
            return Err(ExchangeError::Failed);
        }
        Ok(m)
    }

    pub fn closest_cut(&self, n: &DnsName) -> DnsName {
        let mut cur = n.clone();
        while !cur.is_root() {
            if self.deleg.get(&cur, TYPE_NS).is_some() {
                return cur;
            }
            let Some(p) = cur.parent() else {
                break;
            };
            cur = p;
        }
        DnsName::root()
    }

    fn server_addrs<'a>(
        &'a self,
        rc: &'a mut ReqCtx,
        zone: &'a DnsName,
        depth: usize,
    ) -> Pin<Box<dyn Future<Output = Vec<IpAddr>> + Send + 'a>> {
        Box::pin(async move {
            if zone.is_root() {
                return self.order(&self.roots);
            }
            for f in &self.fwd {
                if &f.zone == zone {
                    return self.order(&f.addrs);
                }
            }
            let Some(e) = self.deleg.get(zone, TYPE_NS) else {
                return Vec::new();
            };
            let mut types = vec![TYPE_A];
            if self.use6 {
                types.push(TYPE_AAAA);
            }
            let mut out = Vec::new();
            let mut missing = Vec::new();
            for ns in &e.rrs {
                let Some(ref target) = ns.target else {
                    continue;
                };
                let before = out.len();
                for &t in &types {
                    if let Some(g) = self.glue.get(target, t) {
                        for x in &g.rrs {
                            if let Some(a) = addr_of(x)
                                && self.usable(a)
                            {
                                out.push(a);
                            }
                        }
                    } else if let Some(g) = self.cache.get(target, t)
                        && !g.neg
                    {
                        for x in &g.rrs {
                            if let Some(a) = addr_of(x)
                                && self.usable(a)
                            {
                                out.push(a);
                            }
                        }
                    }
                }
                if out.len() == before {
                    missing.push(target.clone());
                }
            }
            for name in missing.iter().take(MAX_NS_LOOKUPS) {
                if !out.is_empty() {
                    break;
                }
                if name.is_sub(zone) {
                    continue;
                }
                for &t in &types {
                    let sub_res = self.resolve(rc, name, t, depth + 1).await;
                    for x in &sub_res.rrs {
                        if let Some(a) = addr_of(x)
                            && self.usable(a)
                        {
                            out.push(a);
                        }
                    }
                }
            }
            self.order(&out)
        })
    }

    fn classify(
        &self,
        m: &crate::dns::Message,
        zone: &DnsName,
        qname: &DnsName,
        qtype: u16,
    ) -> ClassifyOut {
        let rc = m.rcode();
        if rc != RC_NOERROR && rc != RC_NXDOMAIN {
            return ClassifyOut {
                kind: ClassifyKind::Lame,
                rrs: Vec::new(),
                next: None,
                neg: None,
                child: None,
                parts: Vec::new(),
            };
        }
        let dnssec = self.dnssec.is_some();

        // 1. Answer, possibly through a CNAME chain inside `zone`.
        let mut cur = qname.clone();
        let mut rrs = Vec::new();
        let mut parts = Vec::new();
        for _ in 0..=MAX_CNAME {
            let mut set = Vec::new();
            let mut cn: Option<&Rr> = None;
            for a in &m.an {
                if a.class != 1 || a.name != cur {
                    continue;
                }
                if a.typ == qtype {
                    set.push(a.clone());
                } else if a.typ == TYPE_CNAME && cn.is_none() {
                    cn = Some(a);
                }
            }
            if !set.is_empty() {
                let sigs = if dnssec {
                    covering(&m.an, &cur, qtype)
                } else {
                    Vec::new()
                };
                let proof = if dnssec {
                    proof_records(&m.ns, zone, false)
                } else {
                    Vec::new()
                };
                let ttl = cap_ttl(&mut set, MAX_TTL);
                let mut e = Entry::new_positive(set.clone(), sigs, proof);
                e.exp = crate::cache::unix_now() + (ttl as i64);
                e.ttl = ttl;
                let cached = Arc::new(e).copy_out(ttl);
                self.cache.put(
                    cur.clone(),
                    qtype,
                    Entry::new_positive(set.clone(), cached.sigs.clone(), cached.proof.clone()),
                    ttl,
                );
                let cached_from_store = self.cache.get(&cur, qtype).unwrap_or(cached);
                rrs.extend(set);
                parts.push(Part {
                    owner: cur,
                    typ: qtype,
                    e: cached_from_store,
                });
                return ClassifyOut {
                    kind: ClassifyKind::Answer,
                    rrs,
                    next: None,
                    neg: None,
                    child: None,
                    parts,
                };
            }
            let Some(cn_rr) = cn else {
                break;
            };
            let mut one = vec![cn_rr.clone()];
            let sigs = if dnssec {
                covering(&m.an, &cur, TYPE_CNAME)
            } else {
                Vec::new()
            };
            let proof = if dnssec && sigs.is_empty() {
                dname_records(&m.an, &cur, zone)
            } else {
                Vec::new()
            };
            let ttl = cap_ttl(&mut one, MAX_TTL);
            let fallback = Arc::new(Entry::new_positive(
                one.clone(),
                sigs.clone(),
                proof.clone(),
            ))
            .copy_out(ttl);
            self.cache.put(
                cur.clone(),
                TYPE_CNAME,
                Entry::new_positive(one.clone(), sigs, proof),
                ttl,
            );
            let cached_cn = self.cache.get(&cur, TYPE_CNAME).unwrap_or(fallback);
            rrs.push(one[0].clone());
            parts.push(Part {
                owner: cur.clone(),
                typ: TYPE_CNAME,
                e: cached_cn,
            });
            let Some(target) = cn_rr.target.clone() else {
                break;
            };
            cur = target;
            if !cur.is_sub(zone) {
                break;
            }
        }
        if !rrs.is_empty() {
            return ClassifyOut {
                kind: ClassifyKind::Answer,
                rrs,
                next: Some(cur),
                neg: None,
                child: None,
                parts,
            };
        }

        // 2. Negative answers.
        let mut soa: Vec<Rr> = Vec::new();
        for x in &m.ns {
            if x.typ == TYPE_SOA
                && x.class == 1
                && x.data.len() >= 22
                && qname.is_sub(&x.name)
                && x.name.is_sub(zone)
            {
                soa.push(x.clone());
                break;
            }
        }
        let mut neg_ttl = 30u32;
        if !soa.is_empty() {
            let d = &soa[0].data;
            let min_soa = u32::from_be_bytes([
                d[d.len() - 4],
                d[d.len() - 3],
                d[d.len() - 2],
                d[d.len() - 1],
            ]);
            neg_ttl = soa[0].ttl.min(min_soa).min(MAX_NEG_TTL);
            soa[0].ttl = neg_ttl;
        }
        let proof = if dnssec {
            proof_records(&m.ns, zone, true)
        } else {
            Vec::new()
        };
        if rc == RC_NXDOMAIN {
            let fallback = Arc::new(Entry::new_negative(soa.clone(), RC_NXDOMAIN, proof.clone()))
                .copy_out(neg_ttl);
            self.cache.put(
                qname.clone(),
                0,
                Entry::new_negative(soa, RC_NXDOMAIN, proof),
                neg_ttl,
            );
            let cached = self.cache.get(qname, 0).unwrap_or(fallback);
            return ClassifyOut {
                kind: ClassifyKind::Negative,
                rrs: Vec::new(),
                next: None,
                neg: Some(cached.clone()),
                child: None,
                parts: vec![Part {
                    owner: qname.clone(),
                    typ: 0,
                    e: cached,
                }],
            };
        }

        // 3. Referral to a child zone.
        if soa.is_empty() {
            let mut child: Option<DnsName> = None;
            let mut nsset: Vec<Rr> = Vec::new();
            for x in &m.ns {
                if x.typ != TYPE_NS || x.class != 1 {
                    continue;
                }
                if !x.name.is_sub(zone) {
                    return ClassifyOut {
                        kind: ClassifyKind::Lame,
                        rrs: Vec::new(),
                        next: None,
                        neg: None,
                        child: None,
                        parts: Vec::new(),
                    };
                }
                if &x.name != zone
                    && qname.is_sub(&x.name)
                    && (child.is_none() || child.as_ref() == Some(&x.name))
                {
                    child = Some(x.name.clone());
                    nsset.push(x.clone());
                }
            }
            if let Some(ch) = child {
                let deleg_ttl = cap_ttl(&mut nsset, MAX_TTL).max(MIN_INFRA_TTL);
                self.deleg.put(
                    ch.clone(),
                    TYPE_NS,
                    Entry::new_positive(nsset.clone(), Vec::new(), Vec::new()),
                    deleg_ttl,
                );
                let mut glue: HashMap<CacheKey, Vec<Rr>> = HashMap::new();
                for x in &m.ar {
                    if addr_of(x).is_none() || x.class != 1 || !x.name.is_sub(zone) {
                        continue;
                    }
                    if nsset.iter().any(|ns| ns.target.as_ref() == Some(&x.name)) {
                        glue.entry(CacheKey {
                            name: x.name.clone(),
                            typ: x.typ,
                        })
                        .or_default()
                        .push(x.clone());
                    }
                }
                for (k, mut set) in glue {
                    let gttl = cap_ttl(&mut set, MAX_TTL).max(MIN_INFRA_TTL);
                    self.glue.put(
                        k.name,
                        k.typ,
                        Entry::new_positive(set, Vec::new(), Vec::new()),
                        gttl,
                    );
                }
                if dnssec {
                    self.referral_ds(m, &ch);
                }
                return ClassifyOut {
                    kind: ClassifyKind::Referral,
                    rrs: Vec::new(),
                    next: None,
                    neg: None,
                    child: Some(ch),
                    parts: Vec::new(),
                };
            }
        }

        // 4. NODATA.
        let fallback =
            Arc::new(Entry::new_negative(soa.clone(), RC_NOERROR, proof.clone())).copy_out(neg_ttl);
        self.cache.put(
            qname.clone(),
            qtype,
            Entry::new_negative(soa, RC_NOERROR, proof),
            neg_ttl,
        );
        let cached = self.cache.get(qname, qtype).unwrap_or(fallback);
        ClassifyOut {
            kind: ClassifyKind::Negative,
            rrs: Vec::new(),
            next: None,
            neg: Some(cached.clone()),
            child: None,
            parts: vec![Part {
                owner: qname.clone(),
                typ: qtype,
                e: cached,
            }],
        }
    }

    fn referral_ds(&self, m: &crate::dns::Message, child: &DnsName) {
        let mut ds: Vec<Rr> =
            m.ns.iter()
                .filter(|x| x.typ == TYPE_DS && x.class == 1 && &x.name == child)
                .cloned()
                .collect();
        let sigs = covering(&m.ns, child, TYPE_DS);
        if !ds.is_empty() && !sigs.is_empty() {
            let ttl = cap_ttl(&mut ds, MAX_TTL);
            self.cache.put(
                child.clone(),
                TYPE_DS,
                Entry::new_positive(ds, sigs, Vec::new()),
                ttl,
            );
        }
    }

    async fn iterate(
        &self,
        rc: &mut ReqCtx,
        qname: &DnsName,
        qtype: u16,
        depth: usize,
    ) -> Option<(Vec<Rr>, Option<DnsName>, Option<CachedEntry>, Vec<Part>)> {
        let start = if qtype == TYPE_DS && !qname.is_root() {
            qname.parent().unwrap_or_else(DnsName::root)
        } else {
            qname.clone()
        };
        let mut zone = self.closest_cut(&start);
        let fwd = self.forward_for(&start);
        if let Some(f) = fwd
            && f.zone.len() > zone.len()
        {
            zone = f.zone.clone();
        }
        let mut minimise = self.qmin && fwd.is_none();
        let mut known = zone.clone();
        let mut mcount = 0usize;

        'steps: for _ in 0..MAX_REFERRALS {
            let mut ask = qname.clone();
            let mut atype = qtype;
            if minimise {
                loop {
                    let candidate = minimised_name(qname, &known, mcount);
                    if &candidate == qname {
                        ask = qname.clone();
                        break;
                    }
                    if let Some(e) = self.cache.get(&candidate, TYPE_A)
                        && (!e.neg || e.rcode == RC_NOERROR)
                    {
                        known = candidate;
                        continue;
                    }
                    ask = candidate;
                    atype = TYPE_A;
                    mcount += 1;
                    break;
                }
            }

            let addrs = self.server_addrs(rc, &zone, depth).await;
            for a in addrs.into_iter().take(MAX_TRIES) {
                let m = match self.exchange(rc, a, &ask, atype).await {
                    Ok(m) => m,
                    Err(ExchangeError::GiveUp) => return None,
                    Err(ExchangeError::Failed) => continue,
                };
                if &ask != qname {
                    let mut kind = ClassifyKind::Lame;
                    let mut nx = None;
                    let mut child = None;
                    if m.rcode() == RC_NOERROR {
                        let c = self.classify(&m, &zone, &ask, atype);
                        kind = c.kind;
                        nx = c.next;
                        child = c.child;
                    }
                    match kind {
                        ClassifyKind::Referral => {
                            let ch = child.unwrap();
                            zone = ch.clone();
                            known = ch;
                        }
                        ClassifyKind::Answer if nx.is_none() => {
                            known = ask;
                        }
                        ClassifyKind::Negative => {
                            known = ask;
                        }
                        _ => {
                            self.n_min_fallback.fetch_add(1, Ordering::Relaxed);
                            minimise = false;
                        }
                    }
                    continue 'steps;
                }

                let c = self.classify(&m, &zone, qname, qtype);
                match c.kind {
                    ClassifyKind::Answer => {
                        return Some((c.rrs, c.next, None, c.parts));
                    }
                    ClassifyKind::Negative => {
                        return Some((Vec::new(), None, c.neg, c.parts));
                    }
                    ClassifyKind::Referral => {
                        let ch = c.child.unwrap();
                        zone = ch.clone();
                        known = ch;
                        continue 'steps;
                    }
                    ClassifyKind::Lame => {
                        self.record(a, Duration::ZERO, false);
                    }
                }
            }

            if !zone.is_root() {
                self.deleg.del(&zone, TYPE_NS);
            }
            return None;
        }
        None
    }

    pub fn resolve<'a>(
        &'a self,
        rc: &'a mut ReqCtx,
        qname: &'a DnsName,
        qtype: u16,
        depth: usize,
    ) -> Pin<Box<dyn Future<Output = ResolveResult> + Send + 'a>> {
        Box::pin(async move {
            let mut res = ResolveResult::default();
            if depth > MAX_DEPTH {
                res.rcode = RC_SERVFAIL;
                return res;
            }
            let mut cur = qname.clone();
            for _ in 0..=MAX_CNAME {
                if let Some(e) = self.cache.get(&cur, 0) {
                    res.rcode = RC_NXDOMAIN;
                    res.soa = e.rrs.clone();
                    res.parts.push(Part {
                        owner: cur,
                        typ: 0,
                        e,
                    });
                    return res;
                }
                if let Some(e) = self.cache.get(&cur, qtype) {
                    if e.neg {
                        res.rcode = e.rcode;
                        res.soa = e.rrs.clone();
                    } else {
                        res.rrs.extend(e.rrs.clone());
                    }
                    res.parts.push(Part {
                        owner: cur,
                        typ: qtype,
                        e,
                    });
                    return res;
                }
                if qtype != TYPE_CNAME
                    && let Some(e) = self.cache.get(&cur, TYPE_CNAME)
                    && !e.neg
                    && !e.rrs.is_empty()
                    && let Some(target) = e.rrs[0].target.clone()
                {
                    res.rrs.push(e.rrs[0].clone());
                    res.parts.push(Part {
                        owner: cur,
                        typ: TYPE_CNAME,
                        e,
                    });
                    cur = target;
                    continue;
                }
                let Some((rrs, next, neg, pp)) = self.iterate(rc, &cur, qtype, depth).await else {
                    res.rrs.clear();
                    res.parts.clear();
                    res.rcode = RC_SERVFAIL;
                    return res;
                };
                res.rrs.extend(rrs);
                res.parts.extend(pp);
                if let Some(ng) = neg {
                    res.rcode = ng.rcode;
                    res.soa = ng.rrs;
                    return res;
                }
                let Some(next_name) = next else {
                    return res;
                };
                cur = next_name;
            }
            res.rrs.clear();
            res.rcode = RC_SERVFAIL;
            res
        })
    }

    fn stale_result(&self, qname: &DnsName, qtype: u16) -> Option<ResolveResult> {
        if self.cache.stale_secs == 0 {
            return None;
        }
        let mut res = ResolveResult::default();
        let mut cur = qname.clone();
        for _ in 0..=MAX_CNAME {
            if let Some(e) = self.cache.get_stale(&cur, 0) {
                res.rcode = RC_NXDOMAIN;
                res.soa = e.rrs.clone();
                res.parts.push(Part {
                    owner: cur,
                    typ: 0,
                    e,
                });
                return Some(res);
            }
            if let Some(e) = self.cache.get_stale(&cur, qtype) {
                if e.neg {
                    res.rcode = e.rcode;
                    res.soa = e.rrs.clone();
                } else {
                    res.rrs.extend(e.rrs.clone());
                }
                res.parts.push(Part {
                    owner: cur,
                    typ: qtype,
                    e,
                });
                return Some(res);
            }
            let e = self.cache.get_stale(&cur, TYPE_CNAME)?;
            if qtype == TYPE_CNAME || e.neg || e.rrs.is_empty() {
                return None;
            }
            let target = e.rrs[0].target.clone()?;
            res.rrs.push(e.rrs[0].clone());
            res.parts.push(Part {
                owner: cur,
                typ: TYPE_CNAME,
                e,
            });
            cur = target;
        }
        None
    }

    pub async fn lookup(self: &Arc<Self>, qname: &DnsName, qtype: u16) -> ResolveResult {
        if self.fail.get(qname, qtype).is_some() {
            if let Some(st) = self.stale_result(qname, qtype) {
                self.n_stale.fetch_add(1, Ordering::Relaxed);
                return self.checked(st).await;
            }
            return ResolveResult {
                rcode: RC_SERVFAIL,
                ..Default::default()
            };
        }

        let k = CacheKey {
            name: qname.clone(),
            typ: qtype,
        };
        let mut rx = {
            let mut guard = self.flight.lock().unwrap();
            if let Some(existing) = guard.get(&k) {
                existing.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                guard.insert(k.clone(), rx.clone());
                let this = Arc::clone(self);
                let qn = qname.clone();
                let key = k.clone();
                tokio::spawn(async move {
                    let res = this.resolve_top(&qn, qtype).await;
                    this.flight.lock().unwrap().remove(&key);
                    let _ = tx.send(Some(res));
                });
                rx
            }
        };

        if self.cache.stale_secs > 0 {
            let sleep = tokio::time::sleep(STALE_WAIT);
            tokio::pin!(sleep);
            let fast = tokio::select! {
                wait_res = rx.wait_for(|v| v.is_some()) => {
                    Some(wait_res.ok().and_then(|val| val.as_ref().cloned()))
                }
                _ = &mut sleep => None,
            };
            if let Some(res_opt) = fast {
                let res = res_opt.unwrap_or(ResolveResult {
                    rcode: RC_SERVFAIL,
                    ..Default::default()
                });
                if res.rcode == RC_SERVFAIL
                    && let Some(st) = self.stale_result(qname, qtype)
                {
                    self.n_stale.fetch_add(1, Ordering::Relaxed);
                    return self.checked(st).await;
                }
                return res;
            }
            if let Some(st) = self.stale_result(qname, qtype) {
                self.n_stale.fetch_add(1, Ordering::Relaxed);
                return self.checked(st).await;
            }
            return match rx.wait_for(|v| v.is_some()).await {
                Ok(val) => val.as_ref().unwrap().clone(),
                Err(_) => ResolveResult {
                    rcode: RC_SERVFAIL,
                    ..Default::default()
                },
            };
        } else {
            match rx.wait_for(|v| v.is_some()).await {
                Ok(val) => val.as_ref().unwrap().clone(),
                Err(_) => ResolveResult {
                    rcode: RC_SERVFAIL,
                    ..Default::default()
                },
            }
        }
    }

    async fn resolve_top(self: &Arc<Self>, qname: &DnsName, qtype: u16) -> ResolveResult {
        let before = self.n_upstream.load(Ordering::Relaxed);
        let mut rc = ReqCtx::new(CLIENT_TIMEOUT, QUERY_BUDGET);
        let res = self.resolve(&mut rc, qname, qtype, 0).await;
        if res.rcode == RC_SERVFAIL {
            self.n_fail.fetch_add(1, Ordering::Relaxed);
            self.fail.put(
                qname.clone(),
                qtype,
                Entry::new_negative(Vec::new(), RC_SERVFAIL, Vec::new()),
                FAIL_TTL,
            );
        } else if self.n_upstream.load(Ordering::Relaxed) == before
            && self.prefetch
            && self.cache.nearly_expired(qname, qtype)
        {
            let this = Arc::clone(self);
            let qn = qname.clone();
            tokio::spawn(async move {
                this.refresh(&qn, qtype).await;
            });
        }
        if res.rcode != RC_SERVFAIL && self.n_upstream.load(Ordering::Relaxed) == before {
            self.n_hits.fetch_add(1, Ordering::Relaxed);
        }
        self.checked(res).await
    }

    async fn checked(&self, mut res: ResolveResult) -> ResolveResult {
        if let Some(ref v) = self.dnssec
            && res.rcode != RC_SERVFAIL
            && !res.parts.is_empty()
        {
            let mut vctx = VCtx::new(self, v);
            res.sec = vctx.validate(&res).await;
        }
        res
    }

    async fn refresh(&self, qname: &DnsName, qtype: u16) {
        self.n_prefetch.fetch_add(1, Ordering::Relaxed);
        let mut rc = ReqCtx::new(CLIENT_TIMEOUT, QUERY_BUDGET);
        let _ = self.iterate(&mut rc, qname, qtype, 0).await;
    }

    pub fn local_answer(&self, qname: &DnsName, qtype: u16) -> Option<ResolveResult> {
        if qname.is_sub(&self.localhost) {
            let mut res = ResolveResult::default();
            match qtype {
                TYPE_A => {
                    res.rrs.push(Rr {
                        name: qname.clone(),
                        typ: TYPE_A,
                        class: 1,
                        ttl: 3600,
                        data: vec![127, 0, 0, 1],
                        target: None,
                    });
                }
                TYPE_AAAA => {
                    let mut v6 = vec![0u8; 16];
                    v6[15] = 1;
                    res.rrs.push(Rr {
                        name: qname.clone(),
                        typ: TYPE_AAAA,
                        class: 1,
                        ttl: 3600,
                        data: v6,
                        target: None,
                    });
                }
                _ => {}
            }
            return Some(res);
        }
        if self.forward_for(qname).is_some() {
            return None;
        }
        if self.local_nx.iter().any(|z| qname.is_sub(z)) {
            return Some(ResolveResult {
                rcode: RC_NXDOMAIN,
                ..Default::default()
            });
        }
        None
    }

    pub async fn handle(
        self: &Arc<Self>,
        req: &[u8],
        udp: bool,
        client: IpAddr,
    ) -> Option<Vec<u8>> {
        if req.len() < 12 {
            return None;
        }
        let flags = u16::from_be_bytes([req[2], req[3]]);
        if flags & 0x8000 != 0 {
            return None;
        }
        if (flags >> 11) & 0xF != 0 {
            return Some(err_reply(req, RC_NOTIMP));
        }
        let Ok(m) = parse_msg(req) else {
            return Some(err_reply(req, RC_FORMERR));
        };
        if m.qraw.len() != m.qname.len() {
            return Some(err_reply(req, RC_FORMERR));
        }
        self.n_queries.fetch_add(1, Ordering::Relaxed);

        let mut cookie_out: Option<Vec<u8>> = None;
        let mut bad_cookie = false;
        if m.has_cookie {
            let Ok((cc, sc)) = split_cookie(&m.cookie) else {
                return Some(err_reply(req, RC_FORMERR));
            };
            let now = SystemTime::now();
            let (ok, fresh) = if !sc.is_empty() {
                self.cookies.check_server_cookie(cc, sc, client, now)
            } else {
                (false, false)
            };
            if ok && fresh {
                cookie_out = Some(m.cookie.clone());
            } else {
                if !sc.is_empty() && !ok && udp {
                    bad_cookie = true;
                }
                let mut out = Vec::with_capacity(24);
                out.extend_from_slice(cc);
                out.extend_from_slice(&self.cookies.new_server_cookie(cc, client, now));
                cookie_out = Some(out);
            }
        }

        let limit = if !udp {
            65535
        } else if m.edns {
            m.edns_size.clamp(512, MAX_UDP_PAYLOAD)
        } else {
            512
        };

        let mut res = ResolveResult::default();
        if m.edns && m.edns_ver != 0 {
            res.rcode = RC_BADVERS;
        } else if bad_cookie {
            res.rcode = RC_BADCOOKIE;
        } else if m.qclass != 1
            || (flags & 0x0100) == 0
            || m.qtype == 0
            || m.qtype == TYPE_OPT
            || (249..=254).contains(&m.qtype)
        {
            res.rcode = RC_REFUSED;
        } else if m.qtype == TYPE_ANY {
            res.rrs.push(Rr {
                name: m.qname.clone(),
                typ: TYPE_HINFO,
                class: 1,
                ttl: 3600,
                data: b"\x07RFC8482\x00".to_vec(),
                target: None,
            });
        } else if let Some(local) = self.local_answer(&m.qname, m.qtype) {
            res = local;
        } else {
            res = self.lookup(&m.qname, m.qtype).await;
        }

        let cd = flags & 0x0010 != 0;
        let mut ede: Option<Verdict> = None;
        if res.sec.st == SecState::Bogus && !cd {
            ede = Some(res.sec.clone());
            res = ResolveResult {
                rcode: RC_SERVFAIL,
                ..Default::default()
            };
        }
        let ad = res.sec.st == SecState::Secure && (m.do_bit || (flags & 0x0020) != 0);
        let (an, ns) = if m.do_bit && res.sec.st != SecState::None {
            dnssec_sections(&res)
        } else {
            (res.rrs.clone(), res.soa.clone())
        };

        let build = |an: &[Rr], ns: &[Rr], tc: bool| -> Vec<u8> {
            let mut buf = Vec::with_capacity(512);
            buf.extend_from_slice(&req[..2]);
            buf.extend_from_slice(&[0u8; 10]);
            buf.extend_from_slice(&req[12..12 + m.qraw.len() + 4]);
            let mut comp = HashMap::with_capacity(8);
            let mut n_cur = m.qname.clone();
            let mut off = 12usize;
            while n_cur.len() > 1 {
                let l = 1 + (n_cur.as_bytes()[0] as usize);
                comp.insert(n_cur.clone(), off);
                off += l;
                let Some(p) = n_cur.parent() else {
                    break;
                };
                n_cur = p;
            }
            let mut packer = Packer::new(buf, comp);
            for x in an {
                packer.pack_rr(x);
            }
            for x in ns {
                packer.pack_rr(x);
            }
            let mut nar = 0u16;
            if m.edns {
                let mut opts: Vec<u8> = Vec::new();
                if let Some(ref co) = cookie_out {
                    opts.extend_from_slice(&OPT_COOKIE.to_be_bytes());
                    opts.extend_from_slice(&(co.len() as u16).to_be_bytes());
                    opts.extend_from_slice(co);
                }
                if let Some(ref e) = ede {
                    let text = if e.why.len() > 200 {
                        let mut end = 200;
                        while !e.why.is_char_boundary(end) {
                            end -= 1;
                        }
                        &e.why[..end]
                    } else {
                        &e.why
                    };
                    opts.extend_from_slice(&OPT_EDE.to_be_bytes());
                    opts.extend_from_slice(&((2 + text.len()) as u16).to_be_bytes());
                    opts.extend_from_slice(&e.ede.to_be_bytes());
                    opts.extend_from_slice(text.as_bytes());
                }
                let do_flag = if m.do_bit { 0x80u8 } else { 0u8 };
                packer.buf.extend_from_slice(&[
                    0,
                    0,
                    TYPE_OPT as u8,
                    (MAX_UDP_PAYLOAD >> 8) as u8,
                    (MAX_UDP_PAYLOAD & 0xFF) as u8,
                    (res.rcode >> 4) as u8,
                    0,
                    do_flag,
                    0,
                    (opts.len() >> 8) as u8,
                    opts.len() as u8,
                ]);
                packer.buf.extend_from_slice(&opts);
                nar = 1;
            }
            let mut f = 0x8080 | (flags & 0x0110) | (res.rcode & 0xF);
            if tc {
                f |= 0x0200;
            }
            if ad {
                f |= 0x0020;
            }
            packer.buf[2..4].copy_from_slice(&f.to_be_bytes());
            packer.buf[4..6].copy_from_slice(&1u16.to_be_bytes());
            packer.buf[6..8].copy_from_slice(&(an.len() as u16).to_be_bytes());
            packer.buf[8..10].copy_from_slice(&(ns.len() as u16).to_be_bytes());
            packer.buf[10..12].copy_from_slice(&nar.to_be_bytes());
            packer.buf
        };

        let resp = build(&an, &ns, false);
        if resp.len() > limit {
            return Some(build(&[], &[], true));
        }
        Some(resp)
    }

    pub fn reload(&self, old: &Settings, args: &[String]) -> Settings {
        let st = match parse_settings(args) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("reload failed, keeping the running settings: {e}");
                return old.clone();
            }
        };
        let allow = match st.acl() {
            Ok(a) => a,
            Err(e) => {
                eprintln!("reload failed, keeping the running settings: {e}");
                return old.clone();
            }
        };
        let allow_len = allow.0.len();
        self.clients.store(Arc::new(allow));

        if !st.cookie_secret.is_empty() {
            match crate::cookies::load_cookie_secret(Some(&st.cookie_secret)) {
                Ok(cs) => self.cookies.install_secret(cs),
                Err(e) => eprintln!("reload: keeping the old cookie secret: {e}"),
            }
        }
        if !st.tls_cert.is_empty() && self.tls.has_cert() {
            match self.tls.load_certificate(&st.tls_cert, &st.tls_key) {
                Ok(()) => eprintln!("reload: TLS certificate reloaded"),
                Err(e) => eprintln!("reload: keeping the old TLS certificate: {e}"),
            }
        }
        if let Some(ref v) = self.dnssec {
            let ntas = st.ntas().unwrap_or_default();
            let count = ntas.len();
            let names_dbg: Vec<String> = ntas.iter().map(|n| n.to_string()).collect();
            v.set_nta(ntas);
            v.flush();
            if count > 0 {
                eprintln!(
                    "reload: not validating [{}] (negative trust anchors)",
                    names_dbg.join(" ")
                );
            }
        }
        self.cache.set_max(st.size);
        self.deleg.set_max((st.size / 4).max(1));
        self.glue.set_max((st.size / 4).max(1));
        self.fail.set_max((st.size / 4).max(1));
        if st.restart_fingerprint() != old.restart_fingerprint() {
            eprintln!(
                "reload: -listen, -root, -forward, -dot, -doh, -pq-only, -qname-minimisation, -dnssec, -trust-anchor, -4 and -port only change on restart"
            );
        }
        eprintln!(
            "reloaded: {} client networks allowed, cache size {}; cache kept",
            allow_len, st.size
        );
        st
    }

    pub fn flush_all(&self) -> usize {
        let mut n = self.cache.flush() + self.deleg.flush() + self.glue.flush() + self.fail.flush();
        if let Some(ref v) = self.dnssec {
            v.flush();
        }
        let _ = &mut n;
        n
    }

    pub fn stats_line(&self) -> String {
        let cached = self.cache.len();
        let (sec, insec, bogus) = match self.dnssec {
            Some(ref v) => (
                v.n_secure.load(Ordering::Relaxed),
                v.n_insecure.load(Ordering::Relaxed),
                v.n_bogus.load(Ordering::Relaxed),
            ),
            None => (0, 0, 0),
        };
        format!(
            "queries {}, answered from cache {}, upstream queries {}, failures {}, stale answers {}, prefetches {}, cached sets {}, minimisation fallbacks {}, upstream BADCOOKIE retries {}, dnssec secure {}, dnssec insecure {}, dnssec bogus {}, encrypted sessions {} post-quantum / {} classical",
            self.n_queries.load(Ordering::Relaxed),
            self.n_hits.load(Ordering::Relaxed),
            self.n_upstream.load(Ordering::Relaxed),
            self.n_fail.load(Ordering::Relaxed),
            self.n_stale.load(Ordering::Relaxed),
            self.n_prefetch.load(Ordering::Relaxed),
            cached,
            self.n_min_fallback.load(Ordering::Relaxed),
            self.n_bad_cookie.load(Ordering::Relaxed),
            sec,
            insec,
            bogus,
            self.tls.pq_conns.load(Ordering::Relaxed),
            self.tls.classic_conns.load(Ordering::Relaxed),
        )
    }
}

pub fn build_forward_table(
    specs: &[String],
) -> Result<(Vec<FwdZone>, HashMap<IpAddr, u16>), String> {
    let mut fwd = Vec::new();
    let mut fwd_to: HashMap<IpAddr, u16> = HashMap::new();
    for spec in specs {
        let (f, ports) = parse_forward(spec, 53)?;
        for (a, p) in ports {
            if let Some(&op) = fwd_to.get(&a)
                && op != p
            {
                return Err(format!("-forward: {a} is used with two different ports"));
            }
            fwd_to.insert(a, p);
        }
        fwd.push(f);
    }
    fwd.sort_by_key(|a| std::cmp::Reverse(a.zone.len()));
    Ok((fwd, fwd_to))
}

fn cap_ttl(rrs: &mut [Rr], limit: u32) -> u32 {
    let mut ttl = limit;
    for x in rrs.iter() {
        ttl = ttl.min(x.ttl);
    }
    for x in rrs.iter_mut() {
        x.ttl = ttl;
    }
    ttl
}

fn proof_records(ns: &[Rr], zone: &DnsName, with_soa: bool) -> Vec<Rr> {
    let mut out = Vec::new();
    for x in ns {
        if x.class != 1 || !x.name.is_sub(zone) {
            continue;
        }
        match x.typ {
            crate::dns::TYPE_NSEC | crate::dns::TYPE_NSEC3 => out.push(x.clone()),
            TYPE_RRSIG if x.data.len() >= 2 => {
                let c = u16::from_be_bytes([x.data[0], x.data[1]]);
                if c == crate::dns::TYPE_NSEC
                    || c == crate::dns::TYPE_NSEC3
                    || (with_soa && c == TYPE_SOA)
                {
                    out.push(x.clone());
                }
            }
            _ => {}
        }
    }
    out
}

fn dname_records(an: &[Rr], n: &DnsName, zone: &DnsName) -> Vec<Rr> {
    let mut out = Vec::new();
    for x in an {
        if x.typ == TYPE_DNAME
            && x.class == 1
            && n.is_sub(&x.name)
            && &x.name != n
            && x.name.is_sub(zone)
        {
            out.push(x.clone());
            out.extend(covering(an, &x.name, TYPE_DNAME));
            break;
        }
    }
    out
}

fn dnssec_sections(res: &ResolveResult) -> (Vec<Rr>, Vec<Rr>) {
    let mut an = Vec::new();
    let mut ns = Vec::new();
    for p in &res.parts {
        if p.e.neg {
            ns.extend(p.e.rrs.clone());
            ns.extend(p.e.proof.clone());
            continue;
        }
        let mut dname = Vec::new();
        let mut rest = Vec::new();
        for x in &p.e.proof {
            if x.typ == TYPE_DNAME
                || (x.typ == TYPE_RRSIG
                    && x.data.len() >= 2
                    && u16::from_be_bytes([x.data[0], x.data[1]]) == TYPE_DNAME)
            {
                dname.push(x.clone());
            } else {
                rest.push(x.clone());
            }
        }
        an.extend(dname);
        an.extend(p.e.rrs.clone());
        an.extend(p.e.sigs.clone());
        ns.extend(rest);
    }
    (an, ns)
}

fn is_link_local(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}
