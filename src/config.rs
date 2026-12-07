use crate::dns::{DnsName, parse_name};
use crate::unmap_ip;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

pub const ROOT_HINTS: &[&str] = &[
    "198.41.0.4",
    "2001:503:ba3e::2:30",
    "170.247.170.2",
    "2801:1b8:10::b",
    "192.33.4.12",
    "2001:500:2::c",
    "199.7.91.13",
    "2001:500:2d::d",
    "192.203.230.10",
    "2001:500:a8::e",
    "192.5.5.241",
    "2001:500:2f::f",
    "192.112.36.4",
    "2001:500:12::d0d",
    "198.97.190.53",
    "2001:500:1::53",
    "192.36.148.17",
    "2001:7fe::53",
    "192.58.128.30",
    "2001:503:c27::2:30",
    "193.0.14.129",
    "2001:7fd::1",
    "199.7.83.42",
    "2001:500:9f::42",
    "202.12.27.33",
    "2001:dc3::35",
];

pub const DEFAULT_ALLOW: &[&str] = &[
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
    "fe80::/10",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpPrefix {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpPrefix {
    pub fn parse(s: &str) -> Result<Self, String> {
        if let Some((ip_s, len_s)) = s.split_once('/') {
            let ip: IpAddr = ip_s
                .parse()
                .map_err(|_| format!("bad -allow network {s:?}"))?;
            let prefix_len: u8 = len_s
                .parse()
                .map_err(|_| format!("bad -allow network {s:?}"))?;
            Self::from_addr(ip, prefix_len).ok_or_else(|| format!("bad -allow network {s:?}"))
        } else {
            let ip: IpAddr = s.parse().map_err(|_| format!("bad -allow network {s:?}"))?;
            let bits = if ip.is_ipv4() { 32 } else { 128 };
            Self::from_addr(ip, bits).ok_or_else(|| format!("bad -allow network {s:?}"))
        }
    }

    pub fn from_addr(ip: IpAddr, len: u8) -> Option<Self> {
        match ip {
            IpAddr::V4(v4) if len <= 32 => {
                let mask = if len == 0 {
                    0
                } else {
                    u32::MAX.checked_shl((32 - len) as u32).unwrap_or(0)
                };
                let net = u32::from(v4) & mask;
                Some(Self::V4 { net, mask })
            }
            IpAddr::V6(v6) if len <= 128 => {
                let mask = if len == 0 {
                    0
                } else {
                    u128::MAX.checked_shl((128 - len) as u32).unwrap_or(0)
                };
                let net = u128::from(v6) & mask;
                Some(Self::V6 { net, mask })
            }
            _ => None,
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Acl(pub Vec<IpPrefix>);

impl Acl {
    pub fn allows(&self, ip: IpAddr) -> bool {
        let ip = unmap_ip(ip);
        self.0.iter().any(|p| p.contains(ip))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FwdZone {
    pub zone: DnsName,
    pub addrs: Vec<IpAddr>,
}

pub fn parse_forward(spec: &str, def_port: u16) -> Result<(FwdZone, HashMap<IpAddr, u16>), String> {
    let Some((z, list)) = spec.split_once('=') else {
        return Err(format!("bad -forward {spec:?}: use ZONE=ADDR[,ADDR...]"));
    };
    if z.is_empty() || list.is_empty() {
        return Err(format!("bad -forward {spec:?}: use ZONE=ADDR[,ADDR...]"));
    }
    let trimmed_z = z.to_ascii_lowercase();
    let trimmed_z = trimmed_z.strip_suffix('.').unwrap_or(&trimmed_z);
    let zn = parse_name(trimmed_z).map_err(|_| format!("bad -forward zone {z:?}"))?;
    if zn.is_root() {
        return Err(format!("bad -forward zone {z:?}"));
    }
    let mut addrs = Vec::new();
    let mut ports = HashMap::new();
    for a in list.split(',') {
        let (ip, port) = if let Ok(sa) = a.parse::<SocketAddr>() {
            (sa.ip(), sa.port())
        } else {
            let trimmed = a.trim_matches(|c| c == '[' || c == ']');
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| format!("bad -forward address {a:?}"))?;
            (ip, def_port)
        };
        let ip = unmap_ip(ip);
        addrs.push(ip);
        ports.insert(ip, port);
    }
    Ok((FwdZone { zone: zn, addrs }, ports))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub listen: Vec<String>,
    pub allowed: Vec<String>,
    pub roots: Vec<String>,
    pub forward: Vec<String>,
    pub dot: Vec<String>,
    pub doh: Vec<String>,
    pub tls_cert: String,
    pub tls_key: String,
    pub pq_only: bool,
    pub qmin: bool,
    pub cookie_secret: String,
    pub dnssec: String,
    pub trust_anchor: String,
    pub nta: Vec<String>,
    pub size: usize,
    pub only4: bool,
    pub prefetch: bool,
    pub stale: Duration,
    pub port: u16,
    pub config: String,
    pub show_version: bool,
    pub healthcheck: String,
    pub show_help: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            listen: Vec::new(),
            allowed: Vec::new(),
            roots: Vec::new(),
            forward: Vec::new(),
            dot: Vec::new(),
            doh: Vec::new(),
            tls_cert: String::new(),
            tls_key: String::new(),
            pq_only: false,
            qmin: true,
            cookie_secret: String::new(),
            dnssec: "off".to_string(),
            trust_anchor: String::new(),
            nta: Vec::new(),
            size: 200_000,
            only4: false,
            prefetch: true,
            stale: Duration::from_secs(24 * 3600),
            port: 53,
            config: String::new(),
            show_version: false,
            healthcheck: String::new(),
            show_help: false,
        }
    }
}

impl Settings {
    pub fn ntas(&self) -> Result<Vec<DnsName>, String> {
        let mut out = Vec::with_capacity(self.nta.len());
        for s in &self.nta {
            let n = parse_name(s).map_err(|_| format!("bad -nta {s:?}"))?;
            out.push(n);
        }
        Ok(out)
    }

    pub fn acl(&self) -> Result<Acl, String> {
        let list: Vec<&str> = if self.allowed.is_empty() {
            DEFAULT_ALLOW.to_vec()
        } else {
            self.allowed.iter().map(String::as_str).collect()
        };
        let mut allow = Vec::with_capacity(list.len());
        for s in list {
            allow.push(IpPrefix::parse(s)?);
        }
        Ok(Acl(allow))
    }

    pub fn restart_fingerprint(&self) -> String {
        format!(
            "{:?}|{:?}|{}|{}|{:?}|{:?}|{:?}|{}|{}|{}|{}",
            self.listen,
            self.roots,
            self.only4,
            self.port,
            self.forward,
            self.dot,
            self.doh,
            self.pq_only,
            self.qmin,
            self.dnssec,
            self.trust_anchor
        )
    }
}

pub fn parse_settings(args: &[String]) -> Result<Settings, String> {
    let st = parse_args(args)?;
    if st.show_help || st.config.is_empty() {
        return Ok(st);
    }
    let data = fs::read_to_string(&st.config).map_err(|e| format!("{}: {e}", st.config))?;
    let mut file_args = Vec::new();
    for raw_line in data.lines() {
        let line = match raw_line.find('#') {
            Some(i) => &raw_line[..i],
            None => raw_line,
        };
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let first = if fields[0].starts_with('-') {
            fields[0].to_string()
        } else {
            format!("-{}", fields[0])
        };
        if first == "-config" || first == "--config" {
            return Err(format!("{}: -config cannot be nested", st.config));
        }
        let clean_name = first.trim_start_matches('-');
        if is_bool_flag(clean_name)
            && fields.len() == 2
            && (fields[1] == "true" || fields[1] == "false")
        {
            file_args.push(format!("{first}={}", fields[1]));
        } else {
            file_args.push(first);
            for f in &fields[1..] {
                file_args.push((*f).to_string());
            }
        }
    }
    let mut combined = file_args;
    combined.extend_from_slice(args);
    parse_args(&combined).map_err(|e| format!("{}: {e}", st.config))
}

fn is_bool_flag(name: &str) -> bool {
    matches!(
        name,
        "4" | "pq-only" | "prefetch" | "qname-minimisation" | "version" | "h" | "help"
    )
}

pub fn parse_args(args: &[String]) -> Result<Settings, String> {
    let mut st = Settings::default();
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if !arg.starts_with('-') || arg == "-" {
            return Err(format!("unexpected argument {arg:?}"));
        }
        if arg == "--" {
            if i + 1 < args.len() {
                return Err(format!("unexpected argument {:?}", args[i + 1]));
            }
            break;
        }
        let stripped = arg.trim_start_matches('-');
        let (name, inline_val) = match stripped.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (stripped, None),
        };

        let next_val = |idx: &mut usize| -> Result<String, String> {
            if let Some(v) = inline_val {
                return Ok(v.to_string());
            }
            if *idx + 1 >= args.len() {
                return Err(format!("flag needs an argument: -{name}"));
            }
            *idx += 1;
            Ok(args[*idx].clone())
        };

        let parse_bool = |v: Option<&str>| -> Result<bool, String> {
            match v {
                None => Ok(true),
                Some("true") | Some("1") | Some("t") | Some("T") | Some("TRUE") => Ok(true),
                Some("false") | Some("0") | Some("f") | Some("F") | Some("FALSE") => Ok(false),
                Some(other) => Err(format!("invalid boolean value {other:?} for -{name}")),
            }
        };

        match name {
            "h" | "help" => {
                st.show_help = true;
                return Ok(st);
            }
            "listen" => st.listen.push(next_val(&mut i)?),
            "allow" => st.allowed.push(next_val(&mut i)?),
            "root" => st.roots.push(next_val(&mut i)?),
            "cache" => {
                let v = next_val(&mut i)?;
                st.size = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid value {v:?} for flag -cache"))?;
            }
            "4" => st.only4 = parse_bool(inline_val)?,
            "stale" => {
                let v = next_val(&mut i)?;
                st.stale = parse_go_duration(&v)?;
            }
            "prefetch" => st.prefetch = parse_bool(inline_val)?,
            "port" => {
                let v = next_val(&mut i)?;
                st.port = v
                    .parse::<u16>()
                    .map_err(|_| format!("invalid value {v:?} for flag -port"))?;
            }
            "forward" => st.forward.push(next_val(&mut i)?),
            "dot" => st.dot.push(next_val(&mut i)?),
            "doh" => st.doh.push(next_val(&mut i)?),
            "tls-cert" => st.tls_cert = next_val(&mut i)?,
            "tls-key" => st.tls_key = next_val(&mut i)?,
            "pq-only" => st.pq_only = parse_bool(inline_val)?,
            "qname-minimisation" => st.qmin = parse_bool(inline_val)?,
            "cookie-secret" => st.cookie_secret = next_val(&mut i)?,
            "dnssec" => st.dnssec = next_val(&mut i)?,
            "trust-anchor" => st.trust_anchor = next_val(&mut i)?,
            "nta" => st.nta.push(next_val(&mut i)?),
            "config" => st.config = next_val(&mut i)?,
            "version" => st.show_version = parse_bool(inline_val)?,
            "healthcheck" => st.healthcheck = next_val(&mut i)?,
            other => return Err(format!("flag provided but not defined: -{other}")),
        }
        i += 1;
    }

    if st.size < 100 {
        return Err("-cache must be at least 100".to_string());
    }
    if (!st.dot.is_empty() || !st.doh.is_empty())
        && (st.tls_cert.is_empty() || st.tls_key.is_empty())
    {
        return Err("-dot and -doh need -tls-cert and -tls-key".to_string());
    }
    if st.dnssec != "off" && st.dnssec != "validate" {
        return Err(format!(
            "-dnssec must be off or validate, not {:?}",
            st.dnssec
        ));
    }
    st.ntas()?;
    Ok(st)
}

pub fn parse_go_duration(s: &str) -> Result<Duration, String> {
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    if s.starts_with('-') {
        return Err(format!("duration must not be negative: {s:?}"));
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_nanos: u128 = 0;
    if bytes.is_empty() {
        return Err(format!("invalid duration {s:?}"));
    }
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == num_start || i >= bytes.len() {
            return Err(format!("invalid duration {s:?}"));
        }
        let num: f64 = s[num_start..i]
            .parse()
            .map_err(|_| format!("invalid duration {s:?}"))?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult_ns: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60_000_000_000.0,
            "h" => 3_600_000_000_000.0,
            _ => return Err(format!("unknown unit {unit:?} in duration {s:?}")),
        };
        total_nanos = total_nanos.saturating_add((num * mult_ns) as u128);
    }
    let secs = (total_nanos / 1_000_000_000) as u64;
    let nanos = (total_nanos % 1_000_000_000) as u32;
    Ok(Duration::new(secs, nanos))
}

fn split_host_port(addr: &str) -> Result<(&str, u16), String> {
    if let Some(rest) = addr.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once("]:") else {
            return Err(format!("bad address {addr:?}"));
        };
        let port: u16 = port_part
            .parse()
            .map_err(|_| format!("bad port in {addr:?}"))?;
        return Ok((host, port));
    }
    let Some((host, port_str)) = addr.rsplit_once(':') else {
        return Err(format!("missing port in address {addr:?}"));
    };
    if host.contains(':') {
        return Err(format!("too many colons in address {addr:?}"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("bad port in {addr:?}"))?;
    Ok((host, port))
}

/// Expands a wildcard listen address into one concrete address per local IP,
/// so UDP replies always leave from the address the query arrived on.
pub fn expand_listen_addr(addr: &str) -> Result<(Vec<SocketAddr>, bool), String> {
    let (host, port) = split_host_port(addr)?;
    let (want4, want6) = if host.is_empty() {
        (true, true)
    } else {
        match host.parse::<IpAddr>() {
            Ok(ip) if ip.is_unspecified() => (ip.is_ipv4(), ip.is_ipv6()),
            Ok(ip) => return Ok((vec![SocketAddr::new(ip, port)], false)),
            Err(_) => {
                let sa: SocketAddr = addr
                    .parse()
                    .map_err(|e| format!("bad address {addr:?}: {e}"))?;
                return Ok((vec![sa], false));
            }
        }
    };

    let ifaddrs = if_addrs::get_if_addrs().map_err(|e| format!("listing interfaces: {e}"))?;
    let mut addrs = Vec::new();
    for iface in ifaddrs {
        let ip = unmap_ip(iface.ip());
        let is_link_local = match ip {
            IpAddr::V4(v4) => is_v4_link_local(v4),
            IpAddr::V6(v6) => is_v6_link_local(v6),
        };
        if is_link_local {
            continue;
        }
        if (ip.is_ipv4() && want4) || (ip.is_ipv6() && want6) {
            addrs.push(SocketAddr::new(ip, port));
        }
    }
    Ok((addrs, true))
}

fn is_v4_link_local(ip: Ipv4Addr) -> bool {
    ip.is_link_local()
}

fn is_v6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

pub fn usage_text() -> &'static str {
    "Usage of peyk:
  -4
    	query upstream servers over IPv4 only
  -allow CIDR
    	client network allowed to query, as a CIDR; repeatable (default: loopback and private ranges)
  -cache N
    	maximum number of cached record sets (default 200000)
  -config FILE
    	file of flags, one per line (\"allow 10.0.0.0/8\"); reread on SIGHUP
  -cookie-secret FILE
    	file with the 128-bit DNS cookie secret as 32 hex digits; reread on SIGHUP
  -dnssec string
    	DNSSEC: off, or validate (answers that fail validation get SERVFAIL) (default \"off\")
  -doh ADDR
    	address for DNS over HTTPS (RFC 8484) at /dns-query; repeatable; needs -tls-cert and -tls-key
  -dot ADDR
    	address for DNS over TLS (RFC 7858); repeatable; needs -tls-cert and -tls-key
  -forward ZONE=ADDR[,ADDR...]
    	resolve this zone at these servers instead of the public DNS; repeatable
  -healthcheck ADDR
    	send a localhost DNS probe to ADDR and exit 0 if healthy
  -listen ADDR
    	address to listen on, UDP and TCP; repeatable (default 127.0.0.1:53 and [::1]:53)
  -nta ZONE
    	negative trust anchor: a zone not to validate; repeatable; reread on SIGHUP
  -port N
    	upstream server port (for labs and testing) (default 53)
  -pq-only
    	refuse TLS clients that cannot use the post-quantum X25519MLKEM768 key exchange
  -prefetch
    	refresh popular answers shortly before they expire (default true)
  -qname-minimisation
    	tell each server only as much of the name as it needs (RFC 9156) (default true)
  -root ADDR
    	root server address to use instead of the built-in list; repeatable (for labs and testing)
  -stale DUR
    	serve expired answers for up to this long when lookups fail (default 24h)
  -tls-cert FILE
    	certificate chain (PEM) for DNS over TLS and HTTPS; reread on SIGHUP
  -tls-key FILE
    	private key (PEM) for the certificate
  -trust-anchor FILE
    	file of DS records to use as trust anchors instead of the built-in root KSKs (for labs)
  -version
    	print the version and exit"
}
