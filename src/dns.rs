use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_HINFO: u16 = 13;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_DNAME: u16 = 39;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_DS: u16 = 43;
pub const TYPE_RRSIG: u16 = 46;
pub const TYPE_NSEC: u16 = 47;
pub const TYPE_DNSKEY: u16 = 48;
pub const TYPE_NSEC3: u16 = 50;
pub const TYPE_ANY: u16 = 255;

pub const RC_NOERROR: u16 = 0;
pub const RC_FORMERR: u16 = 1;
pub const RC_SERVFAIL: u16 = 2;
pub const RC_NXDOMAIN: u16 = 3;
pub const RC_NOTIMP: u16 = 4;
pub const RC_REFUSED: u16 = 5;
pub const RC_BADVERS: u16 = 16;
pub const RC_BADCOOKIE: u16 = 23;

pub const OPT_COOKIE: u16 = 10;
pub const OPT_EDE: u16 = 15;

pub const MAX_UDP_PAYLOAD: usize = 1232;
pub const MAX_TTL: u32 = 86400;
pub const MAX_NEG_TTL: u32 = 3600;
pub const MIN_INFRA_TTL: u32 = 10;
pub const FAIL_TTL: u32 = 5;
pub const MAX_CNAME: usize = 12;
pub const MAX_REFERRALS: usize = 30;
pub const MAX_DEPTH: usize = 6;
pub const MAX_TRIES: usize = 5;
pub const MAX_NS_LOOKUPS: usize = 3;
pub const QUERY_BUDGET: i32 = 64;
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(8);
pub const UDP_TIMEOUT: Duration = Duration::from_millis(1500);
pub const TCP_TIMEOUT: Duration = Duration::from_secs(3);
pub const STALE_WAIT: Duration = Duration::from_millis(1800);
pub const MAX_INFLIGHT: usize = 4000;
pub const MAX_TCP_INFLIGHT: usize = 512;
pub const MAX_MINIMISE: usize = 10;
pub const MINIMISE_ONE_LAB: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError;

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed message")
    }
}

impl std::error::Error for WireError {}

/// Domain name in lowercase DNS wire format, e.g. `b"\x03www\x07example\x03com\x00"`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct DnsName(Vec<u8>);

impl DnsName {
    pub fn root() -> Self {
        Self(vec![0])
    }

    pub fn from_wire_bytes(b: Vec<u8>) -> Self {
        Self(b)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn is_root(&self) -> bool {
        self.0.len() <= 1
    }

    pub fn parent(&self) -> Option<DnsName> {
        if self.0.len() <= 1 {
            return None;
        }
        let l = self.0[0] as usize;
        if 1 + l >= self.0.len() {
            return None;
        }
        Some(DnsName(self.0[1 + l..].to_vec()))
    }

    /// Reports whether `self` is at or below `par`.
    pub fn is_sub(&self, par: &DnsName) -> bool {
        let mut s = self.0.as_slice();
        loop {
            if s == par.0.as_slice() {
                return true;
            }
            if s.len() <= 1 {
                return false;
            }
            let l = s[0] as usize;
            if 1 + l >= s.len() {
                return false;
            }
            s = &s[1 + l..];
        }
    }

    pub fn label_count(&self) -> usize {
        let mut c = 0usize;
        let mut s = self.0.as_slice();
        while s.len() > 1 {
            let l = s[0] as usize;
            if 1 + l >= s.len() {
                break;
            }
            c += 1;
            s = &s[1 + l..];
        }
        c
    }

    pub fn labels(&self) -> Vec<&[u8]> {
        let mut out = Vec::new();
        let mut s = self.0.as_slice();
        while s.len() > 1 {
            let l = s[0] as usize;
            if 1 + l >= s.len() {
                break;
            }
            out.push(&s[1..1 + l]);
            s = &s[1 + l..];
        }
        out
    }

    /// Returns the ancestor of `self` (or `self`) with `k` labels.
    pub fn ancestor(&self, k: usize) -> DnsName {
        let mut n = self.clone();
        let count = self.label_count();
        for _ in k..count {
            if let Some(p) = n.parent() {
                n = p;
            } else {
                break;
            }
        }
        n
    }

    /// Longest name both `a` and `b` are at or below.
    pub fn common_ancestor(a: &DnsName, b: &DnsName) -> DnsName {
        let mut a = a.clone();
        let mut b = b.clone();
        let mut ca = a.label_count();
        let mut cb = b.label_count();
        while ca > cb {
            a = a.parent().unwrap_or_else(DnsName::root);
            ca -= 1;
        }
        while cb > ca {
            b = b.parent().unwrap_or_else(DnsName::root);
            cb -= 1;
        }
        while a != b {
            let Some(pa) = a.parent() else {
                return DnsName::root();
            };
            let Some(pb) = b.parent() else {
                return DnsName::root();
            };
            a = pa;
            b = pb;
        }
        a
    }

    pub fn wildcard_of(&self) -> DnsName {
        let mut b = Vec::with_capacity(2 + self.0.len());
        b.push(1);
        b.push(b'*');
        b.extend_from_slice(&self.0);
        DnsName(b)
    }

    /// Label count an RRSIG's `labels` field is compared with: a leading `*` label does not count.
    pub fn owner_labels(&self) -> usize {
        let mut c = self.label_count();
        if self.0.len() > 2 && self.0[0] == 1 && self.0[1] == b'*' {
            c = c.saturating_sub(1);
        }
        c
    }

    /// Canonical DNS name order (RFC 4034 Section 6.1). Names are lowercase already.
    pub fn canon_cmp(&self, other: &DnsName) -> Ordering {
        let la = self.labels();
        let lb = other.labels();
        for (a, b) in la.iter().rev().zip(lb.iter().rev()) {
            let c = a.cmp(b);
            if c != Ordering::Equal {
                return c;
            }
        }
        la.len().cmp(&lb.len())
    }

    pub fn prefix_relative_to(&self, anc: &DnsName) -> Option<&[u8]> {
        if self.0.len() >= anc.0.len() && &self.0[self.0.len() - anc.0.len()..] == anc.0.as_slice()
        {
            Some(&self.0[..self.0.len() - anc.0.len()])
        } else {
            None
        }
    }
}

impl fmt::Display for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        let mut s = self.0.as_slice();
        while s.len() > 1 {
            let l = s[0] as usize;
            if 1 + l > s.len() {
                break;
            }
            for &c in &s[1..1 + l] {
                if c <= b' ' || c > b'~' || c == b'.' || c == b'\\' {
                    write!(f, "\\{:03}", c)?;
                } else {
                    write!(f, "{}", c as char)?;
                }
            }
            f.write_str(".")?;
            s = &s[1 + l..];
        }
        Ok(())
    }
}

pub fn must_name(s: &str) -> DnsName {
    let trimmed = s.trim_matches('.').to_ascii_lowercase();
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for l in trimmed.split('.') {
        if !l.is_empty() {
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
    }
    out.push(0);
    DnsName(out)
}

pub fn parse_name(s: &str) -> Result<DnsName, String> {
    let trimmed = s.trim_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return Ok(DnsName::root());
    }
    for l in trimmed.split('.') {
        if l.is_empty() || l.len() > 63 {
            return Err(format!("bad name {trimmed:?}"));
        }
    }
    if trimmed.len() > 253 {
        return Err(format!("name {trimmed:?} is too long"));
    }
    Ok(must_name(&trimmed))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rr {
    pub name: DnsName,
    pub typ: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
    pub target: Option<DnsName>,
}

pub fn addr_of(x: &Rr) -> Option<IpAddr> {
    if x.typ == TYPE_A && x.data.len() == 4 {
        let octets: [u8; 4] = x.data.as_slice().try_into().ok()?;
        return Some(IpAddr::from(octets));
    }
    if x.typ == TYPE_AAAA && x.data.len() == 16 {
        let octets: [u8; 16] = x.data.as_slice().try_into().ok()?;
        return Some(IpAddr::from(octets));
    }
    None
}

#[derive(Clone, Debug)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub qname: DnsName,
    pub qraw: Vec<u8>,
    pub qtype: u16,
    pub qclass: u16,
    pub an: Vec<Rr>,
    pub ns: Vec<Rr>,
    pub ar: Vec<Rr>,
    pub edns: bool,
    pub edns_size: usize,
    pub edns_ver: u8,
    pub edns_ext: u8,
    pub do_bit: bool,
    pub cookie: Vec<u8>,
    pub has_cookie: bool,
}

impl Message {
    pub fn rcode(&self) -> u16 {
        self.flags & 0xF
    }

    pub fn full_rcode(&self) -> u16 {
        ((self.edns_ext as u16) << 4) | self.rcode()
    }

    pub fn is_truncated(&self) -> bool {
        self.flags & 0x0200 != 0
    }
}

/// Decodes a possibly compressed DNS name starting at `off`, returning `(name, next_offset)`.
pub fn read_name(b: &[u8], mut off: usize) -> Result<(DnsName, usize), WireError> {
    let mut out = Vec::with_capacity(64);
    let mut next: Option<usize> = None;
    loop {
        if off >= b.len() {
            return Err(WireError);
        }
        let l = b[off] as usize;
        if l == 0 {
            let end = next.unwrap_or(off + 1);
            out.push(0);
            return Ok((DnsName(out), end));
        } else if l & 0xC0 == 0xC0 {
            if off + 1 >= b.len() {
                return Err(WireError);
            }
            let p = ((l & 0x3F) << 8) | (b[off + 1] as usize);
            if next.is_none() {
                next = Some(off + 2);
            }
            if p >= off {
                // Pointers must strictly go backwards, preventing compression loops.
                return Err(WireError);
            }
            off = p;
        } else if l > 63 {
            return Err(WireError);
        } else {
            if off + 1 + l > b.len() || out.len() + l + 1 > 254 {
                return Err(WireError);
            }
            out.push(l as u8);
            for &c in &b[off + 1..off + 1 + l] {
                out.push(c.to_ascii_lowercase());
            }
            off += 1 + l;
        }
    }
}

/// Copies rdata, expanding compressed names for types that may carry them.
pub fn norm_rdata(
    b: &[u8],
    s: usize,
    e: usize,
    typ: u16,
) -> Result<(Vec<u8>, Option<DnsName>), WireError> {
    let one = |skip: usize| -> Result<(Vec<u8>, Option<DnsName>), WireError> {
        if e.saturating_sub(s) < skip + 1 {
            return Err(WireError);
        }
        let (n, end) = read_name(b, s + skip)?;
        if end != e {
            return Err(WireError);
        }
        let mut out = Vec::with_capacity(skip + n.len());
        out.extend_from_slice(&b[s..s + skip]);
        out.extend_from_slice(n.as_bytes());
        Ok((out, Some(n)))
    };

    match typ {
        TYPE_NS | TYPE_CNAME | TYPE_PTR | TYPE_DNAME | 3 | 4 | 7 | 8 | 9 => one(0),
        TYPE_MX | 18 | 21 | 36 => one(2),
        TYPE_SRV => one(6),
        TYPE_SOA | 14 | 17 => {
            let (n1, o) = read_name(b, s)?;
            if o > e {
                return Err(WireError);
            }
            let (n2, o2) = read_name(b, o)?;
            if o2 > e || (typ == TYPE_SOA && e - o2 != 20) || (typ != TYPE_SOA && o2 != e) {
                return Err(WireError);
            }
            let mut out = Vec::with_capacity(n1.len() + n2.len() + (e - o2));
            out.extend_from_slice(n1.as_bytes());
            out.extend_from_slice(n2.as_bytes());
            out.extend_from_slice(&b[o2..e]);
            Ok((out, None))
        }
        _ => Ok((b[s..e].to_vec(), None)),
    }
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

pub fn parse_msg(b: &[u8]) -> Result<Message, WireError> {
    if b.len() < 12 {
        return Err(WireError);
    }
    let id = read_u16(b, 0);
    let flags = read_u16(b, 2);
    if read_u16(b, 4) != 1 {
        return Err(WireError);
    }
    let mut off = 12usize;
    let (qname, next_off) = read_name(b, off)?;
    if next_off + 4 > b.len() {
        return Err(WireError);
    }
    let qraw = b[12..next_off].to_vec();
    let qtype = read_u16(b, next_off);
    let qclass = read_u16(b, next_off + 2);
    off = next_off + 4;

    let mut m = Message {
        id,
        flags,
        qname,
        qraw,
        qtype,
        qclass,
        an: Vec::new(),
        ns: Vec::new(),
        ar: Vec::new(),
        edns: false,
        edns_size: 0,
        edns_ver: 0,
        edns_ext: 0,
        do_bit: false,
        cookie: Vec::new(),
        has_cookie: false,
    };

    let truncated = m.is_truncated();
    let counts = [read_u16(b, 6), read_u16(b, 8), read_u16(b, 10)];

    for (sec, &count) in counts.iter().enumerate() {
        for _ in 0..count {
            let (name, rr_off) = match read_name(b, off) {
                Ok(v) if v.1 + 10 <= b.len() => v,
                _ => {
                    if truncated {
                        return Ok(m);
                    }
                    return Err(WireError);
                }
            };
            off = rr_off;
            let typ = read_u16(b, off);
            let class = read_u16(b, off + 2);
            let mut ttl = read_u32(b, off + 4);
            let rdlen = read_u16(b, off + 8) as usize;
            let end = off + 10 + rdlen;
            if end > b.len() {
                if truncated {
                    return Ok(m);
                }
                return Err(WireError);
            }
            if typ == TYPE_OPT {
                if sec == 2 && !m.edns {
                    m.edns = true;
                    m.edns_size = class as usize;
                    m.edns_ver = (ttl >> 16) as u8;
                    m.edns_ext = (ttl >> 24) as u8;
                    m.do_bit = ttl & 0x8000 != 0;
                    let mut o = off + 10;
                    while o + 4 <= end {
                        let code = read_u16(b, o);
                        let l = read_u16(b, o + 2) as usize;
                        if o + 4 + l > end {
                            break;
                        }
                        if code == OPT_COOKIE && !m.has_cookie {
                            m.cookie = b[o + 4..o + 4 + l].to_vec();
                            m.has_cookie = true;
                        }
                        o += 4 + l;
                    }
                }
                off = end;
                continue;
            }
            if ttl > (i32::MAX as u32) {
                ttl = 0;
            }
            let (data, target) = norm_rdata(b, off + 10, end, typ)?;
            off = end;
            let rr = Rr {
                name,
                typ,
                class,
                ttl,
                data,
                target,
            };
            match sec {
                0 => m.an.push(rr),
                1 => m.ns.push(rr),
                _ => m.ar.push(rr),
            }
        }
    }

    Ok(m)
}

pub struct Packer {
    pub buf: Vec<u8>,
    pub comp: HashMap<DnsName, usize>,
}

impl Packer {
    pub fn new(buf: Vec<u8>, comp: HashMap<DnsName, usize>) -> Self {
        Self { buf, comp }
    }

    pub fn pack_name(&mut self, mut n: DnsName) {
        while n.len() > 1 {
            if let Some(&off) = self.comp.get(&n) {
                self.buf.push(0xC0 | ((off >> 8) as u8));
                self.buf.push(off as u8);
                return;
            }
            if self.buf.len() < 0x4000 {
                self.comp.insert(n.clone(), self.buf.len());
            }
            let l = 1 + (n.0[0] as usize);
            self.buf.extend_from_slice(&n.0[..l]);
            n = DnsName(n.0[l..].to_vec());
        }
        self.buf.push(0);
    }

    pub fn pack_rr(&mut self, r: &Rr) {
        self.pack_name(r.name.clone());
        self.buf.extend_from_slice(&r.typ.to_be_bytes());
        self.buf.extend_from_slice(&1u16.to_be_bytes());
        self.buf.extend_from_slice(&r.ttl.to_be_bytes());
        self.buf
            .extend_from_slice(&(r.data.len() as u16).to_be_bytes());
        self.buf.extend_from_slice(&r.data);
    }
}

/// Builds an upstream query with a random ID and 0x20 letter-case randomization.
pub fn build_query(
    qname: &DnsName,
    qtype: u16,
    edns: bool,
    opts: &[u8],
    do_bit: bool,
) -> (Vec<u8>, u16, Vec<u8>) {
    let mut rnd = [0u8; 34];
    let rng = SystemRandom::new();
    let _ = rng.fill(&mut rnd);
    let id = u16::from_be_bytes([rnd[0], rnd[1]]);
    let mut q = Vec::with_capacity(12 + qname.len() + 15 + opts.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    q.extend_from_slice(qname.as_bytes());
    let qraw_end = 12 + qname.len();
    let mut bit = 0usize;
    let mut i = 12usize;
    while i < qraw_end.saturating_sub(1) {
        let l = q[i] as usize;
        let end = (i + 1 + l).min(qraw_end);
        for c in &mut q[(i + 1)..end] {
            if c.is_ascii_lowercase() {
                if (rnd[2 + ((bit >> 3) & 31)] >> (bit & 7)) & 1 == 1 {
                    *c -= 0x20;
                }
                bit += 1;
            }
        }
        i += 1 + l;
    }
    let qraw = q[12..qraw_end].to_vec();
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    if edns {
        q[11] = 1;
        let flags = if do_bit { 0x80u8 } else { 0u8 };
        q.extend_from_slice(&[
            0,
            0,
            TYPE_OPT as u8,
            (MAX_UDP_PAYLOAD >> 8) as u8,
            (MAX_UDP_PAYLOAD & 0xFF) as u8,
            0,
            0,
            flags,
            0,
            (opts.len() >> 8) as u8,
            opts.len() as u8,
        ]);
        q.extend_from_slice(opts);
    }
    (q, id, qraw)
}

/// Checks that `b` is a matching reply to our query.
pub fn accept_reply(b: &[u8], id: u16, qraw: &[u8], qtype: u16) -> Option<Message> {
    if b.len() < 12 || read_u16(b, 0) != id {
        return None;
    }
    let flags = read_u16(b, 2);
    if flags & 0x8000 == 0 || (flags >> 11) & 0xF != 0 {
        return None;
    }
    if read_u16(b, 4) == 0 && (flags & 0xF) == RC_FORMERR {
        return Some(Message {
            id,
            flags,
            qname: DnsName::root(),
            qraw: Vec::new(),
            qtype: 0,
            qclass: 0,
            an: Vec::new(),
            ns: Vec::new(),
            ar: Vec::new(),
            edns: false,
            edns_size: 0,
            edns_ver: 0,
            edns_ext: 0,
            do_bit: false,
            cookie: Vec::new(),
            has_cookie: false,
        });
    }
    let m = parse_msg(b).ok()?;
    if m.qraw != qraw || m.qtype != qtype || m.qclass != 1 {
        return None;
    }
    Some(m)
}

/// Next name to ask about below `known` on the way to `qname` (RFC 9156 2.3).
pub fn minimised_name(qname: &DnsName, known: &DnsName, count: usize) -> DnsName {
    let total = qname.label_count();
    let have = known.label_count();
    if total.saturating_sub(have) <= 1 || count >= MAX_MINIMISE {
        return qname.clone();
    }
    let mut add = 1usize;
    if count >= MINIMISE_ONE_LAB {
        let left = MAX_MINIMISE - count;
        add = (total - have).div_ceil(left).max(1);
    }
    if have + add >= total {
        return qname.clone();
    }
    qname.ancestor(have + add)
}

pub fn err_reply(req: &[u8], rcode: u16) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    if req.len() >= 4 {
        out[..2].copy_from_slice(&req[..2]);
        let flags = read_u16(req, 2);
        let rf = 0x8080 | (flags & 0x7900) | (rcode & 0xF);
        out[2..4].copy_from_slice(&rf.to_be_bytes());
    }
    out
}

pub fn type_name(t: u16) -> String {
    match t {
        TYPE_A => "A".to_string(),
        TYPE_NS => "NS".to_string(),
        TYPE_CNAME => "CNAME".to_string(),
        TYPE_SOA => "SOA".to_string(),
        TYPE_MX => "MX".to_string(),
        TYPE_TXT => "TXT".to_string(),
        TYPE_AAAA => "AAAA".to_string(),
        TYPE_DS => "DS".to_string(),
        TYPE_RRSIG => "RRSIG".to_string(),
        TYPE_NSEC => "NSEC".to_string(),
        TYPE_DNSKEY => "DNSKEY".to_string(),
        TYPE_NSEC3 => "NSEC3".to_string(),
        TYPE_DNAME => "DNAME".to_string(),
        TYPE_PTR => "PTR".to_string(),
        TYPE_SRV => "SRV".to_string(),
        _ => format!("TYPE{t}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_minimised_name() {
        let q = must_name("a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.example.com");
        let mut known = must_name("com");
        let mut seen = Vec::new();
        for count in 0.. {
            let ask = minimised_name(&q, &known, count);
            seen.push(ask.to_string());
            if ask == q {
                break;
            }
            assert!(
                ask.label_count() > known.label_count(),
                "no progress at {ask}"
            );
            known = ask;
        }
        assert_eq!(seen[0], "example.com.");
        assert_eq!(seen[3], "n.o.p.example.com.");
        assert!(seen.len() <= MAX_MINIMISE + 1);
        assert_eq!(seen[seen.len() - 1], q.to_string());

        assert_eq!(
            minimised_name(&must_name("www.example.com"), &must_name("example.com"), 0),
            must_name("www.example.com")
        );
    }

    #[test]
    fn test_wire_roundtrip_and_0x20() {
        let qn = must_name("WwW.Example.COM");
        assert_eq!(qn.to_string(), "www.example.com.");
        let (q, id, qraw) = build_query(
            &qn,
            TYPE_A,
            true,
            &[0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8],
            true,
        );
        let mut resp = q.clone();
        resp[2] = 0x84; // QR=1, AA=1
        resp[3] = 0x00;
        let parsed = accept_reply(&resp, id, &qraw, TYPE_A).expect("valid reply");
        assert_eq!(parsed.qname, qn);
        assert!(parsed.edns);
        assert!(parsed.do_bit);
        assert!(parsed.has_cookie);

        // Flipping 0x20 case in reply qname must cause rejection.
        let mut bad_case = resp.clone();
        bad_case[13] ^= 0x20;
        assert!(accept_reply(&bad_case, id, &qraw, TYPE_A).is_none());
    }
}
