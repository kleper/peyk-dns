use crate::cache::{CacheKey, CachedEntry, VerdictMemo, unix_now};
use crate::dns::{
    CLIENT_TIMEOUT, DnsName, QUERY_BUDGET, RC_NXDOMAIN, RC_SERVFAIL, Rr, TYPE_CNAME, TYPE_DNAME,
    TYPE_DNSKEY, TYPE_DS, TYPE_NS, TYPE_NSEC, TYPE_NSEC3, TYPE_RRSIG, TYPE_SOA, parse_name,
    read_name, type_name,
};
use crate::resolver::{Part, ReqCtx, ResolveResult, Resolver};
use arc_swap::ArcSwap;
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, SHA256, SHA384, digest};
use aws_lc_rs::signature;
use data_encoding::BASE32HEX_NOPAD;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

pub const EDE_OTHER: u16 = 0;
pub const EDE_INDETERMINATE: u16 = 5;
pub const EDE_BOGUS: u16 = 6;
pub const EDE_SIG_EXPIRED: u16 = 7;
pub const EDE_SIG_NOT_YET_VALID: u16 = 8;
pub const EDE_DNSKEY_MISSING: u16 = 9;
pub const EDE_RRSIGS_MISSING: u16 = 10;
pub const EDE_NSEC_MISSING: u16 = 12;
pub const EDE_NSEC3_ITERATIONS: u16 = 27;

pub const KEY_ZONE: u16 = 0x0100;
pub const KEY_REVOKE: u16 = 0x0080;

/// RFC 9276: above this many iterations NSEC3 proofs are treated as insecure.
pub const MAX_NSEC3_ITERATIONS: u16 = 150;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SecState {
    #[default]
    None,
    Secure,
    Insecure,
    Bogus,
}

#[derive(Clone, Debug, Default)]
pub struct Verdict {
    pub st: SecState,
    pub ede: u16,
    pub why: String,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self.st {
            SecState::None => "unchecked",
            SecState::Secure => "secure",
            SecState::Insecure => "insecure",
            SecState::Bogus => "bogus",
        };
        f.write_str(s)
    }
}

pub fn v_secure() -> Verdict {
    Verdict {
        st: SecState::Secure,
        ede: 0,
        why: String::new(),
    }
}

pub fn v_insecure(why: impl Into<String>) -> Verdict {
    Verdict {
        st: SecState::Insecure,
        ede: 0,
        why: why.into(),
    }
}

pub fn v_bogus(ede: u16, why: impl Into<String>) -> Verdict {
    Verdict {
        st: SecState::Bogus,
        ede,
        why: why.into(),
    }
}

pub fn worse(a: Verdict, b: Verdict) -> Verdict {
    if a.st == SecState::Bogus || b.st == SecState::None {
        return a;
    }
    if b.st == SecState::Bogus || a.st == SecState::None {
        return b;
    }
    if a.st == SecState::Insecure {
        return a;
    }
    b
}

pub fn supported_algorithm(alg: u8) -> bool {
    matches!(alg, 8 | 10 | 13 | 14 | 15)
}

pub fn verify_algorithm(alg: u8, pub_key: &[u8], data: &[u8], sig: &[u8]) -> bool {
    match alg {
        8 => rsa_verify(
            &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            pub_key,
            data,
            sig,
        ),
        10 => rsa_verify(
            &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
            pub_key,
            data,
            sig,
        ),
        13 => ecdsa_verify(&signature::ECDSA_P256_SHA256_FIXED, 32, pub_key, data, sig),
        14 => ecdsa_verify(&signature::ECDSA_P384_SHA384_FIXED, 48, pub_key, data, sig),
        15 => {
            pub_key.len() == 32
                && signature::UnparsedPublicKey::new(&signature::ED25519, pub_key)
                    .verify(data, sig)
                    .is_ok()
        }
        _ => false,
    }
}

fn rsa_verify(
    alg: &'static signature::RsaParameters,
    pub_key: &[u8],
    data: &[u8],
    sig: &[u8],
) -> bool {
    // RFC 3110: exponent length (1 byte, or 0 + 2 bytes), exponent, modulus.
    if pub_key.len() < 3 {
        return false;
    }
    let (el, off) = if pub_key[0] == 0 {
        (
            u16::from_be_bytes([pub_key[1], pub_key[2]]) as usize,
            3usize,
        )
    } else {
        (pub_key[0] as usize, 1usize)
    };
    if el == 0 || el > 4 || off + el >= pub_key.len() {
        return false;
    }
    let e_raw = &pub_key[off..off + el];
    let n_raw = &pub_key[off + el..];

    let e_trimmed = trim_leading_zeros(e_raw);
    if e_trimmed.is_empty() || e_trimmed.len() > 4 {
        return false;
    }
    let mut e_val = 0u64;
    for &b in e_trimmed {
        e_val = (e_val << 8) | (b as u64);
    }
    if e_val < 3 || e_val > (i32::MAX as u64) {
        return false;
    }

    let n_trimmed = trim_leading_zeros(n_raw);
    if n_trimmed.is_empty() {
        return false;
    }
    let n_bits = (n_trimmed.len() - 1) * 8 + (8 - n_trimmed[0].leading_zeros() as usize);
    if n_bits > 4096 {
        return false;
    }

    let key = signature::RsaPublicKeyComponents {
        n: n_trimmed,
        e: e_trimmed,
    };
    key.verify(alg, data, sig).is_ok()
}

fn trim_leading_zeros(b: &[u8]) -> &[u8] {
    let idx = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[idx..]
}

fn ecdsa_verify(
    alg: &'static signature::EcdsaVerificationAlgorithm,
    size: usize,
    pub_key: &[u8],
    data: &[u8],
    sig: &[u8],
) -> bool {
    if pub_key.len() != 2 * size || sig.len() != 2 * size {
        return false;
    }
    let mut uncompressed = Vec::with_capacity(1 + pub_key.len());
    uncompressed.push(0x04);
    uncompressed.extend_from_slice(pub_key);
    signature::UnparsedPublicKey::new(alg, &uncompressed)
        .verify(data, sig)
        .is_ok()
}

pub fn ds_digest_len(dt: u8) -> Option<usize> {
    match dt {
        1 => Some(20),
        2 => Some(32),
        4 => Some(48),
        _ => None,
    }
}

pub fn ds_digest(dt: u8, data: &[u8]) -> Option<Vec<u8>> {
    match dt {
        1 => Some(digest(&SHA1_FOR_LEGACY_USE_ONLY, data).as_ref().to_vec()),
        2 => Some(digest(&SHA256, data).as_ref().to_vec()),
        4 => Some(digest(&SHA384, data).as_ref().to_vec()),
        _ => None,
    }
}

#[derive(Clone, Debug)]
pub struct SigRec {
    pub covered: u16,
    pub alg: u8,
    pub labels: u8,
    pub orig_ttl: u32,
    pub exp: u32,
    pub inc: u32,
    pub tag: u16,
    pub signer: DnsName,
    pub sig: Vec<u8>,
    pub head: Vec<u8>,
}

pub fn parse_sig(x: &Rr) -> Option<SigRec> {
    let d = &x.data;
    if x.typ != TYPE_RRSIG || d.len() < 19 {
        return None;
    }
    let (signer, end) = read_name(d, 18).ok()?;
    if end >= d.len() {
        return None;
    }
    let mut head = Vec::with_capacity(18 + signer.len());
    head.extend_from_slice(&d[..18]);
    head.extend_from_slice(signer.as_bytes());
    Some(SigRec {
        covered: u16::from_be_bytes([d[0], d[1]]),
        alg: d[2],
        labels: d[3],
        orig_ttl: u32::from_be_bytes([d[4], d[5], d[6], d[7]]),
        exp: u32::from_be_bytes([d[8], d[9], d[10], d[11]]),
        inc: u32::from_be_bytes([d[12], d[13], d[14], d[15]]),
        tag: u16::from_be_bytes([d[16], d[17]]),
        signer,
        sig: d[end..].to_vec(),
        head,
    })
}

#[derive(Clone, Debug)]
pub struct DnsKey {
    pub flags: u16,
    pub alg: u8,
    pub pub_key: Vec<u8>,
    pub tag: u16,
    pub rdata: Vec<u8>,
}

pub fn parse_key(x: &Rr) -> Option<DnsKey> {
    let d = &x.data;
    if x.typ != TYPE_DNSKEY || d.len() < 5 || d[2] != 3 {
        return None;
    }
    Some(DnsKey {
        flags: u16::from_be_bytes([d[0], d[1]]),
        alg: d[3],
        pub_key: d[4..].to_vec(),
        tag: key_tag(d),
        rdata: d.clone(),
    })
}

/// RFC 4034 Appendix B.
pub fn key_tag(rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (i, &b) in rdata.iter().enumerate() {
        if i & 1 == 1 {
            ac = ac.wrapping_add(b as u32);
        } else {
            ac = ac.wrapping_add((b as u32) << 8);
        }
    }
    ac = ac.wrapping_add((ac >> 16) & 0xFFFF);
    ac as u16
}

#[derive(Clone, Debug)]
pub struct DsRec {
    pub tag: u16,
    pub alg: u8,
    pub dt: u8,
    pub digest: Vec<u8>,
}

pub fn parse_ds(x: &Rr) -> Option<DsRec> {
    if x.data.len() < 5 {
        return None;
    }
    Some(DsRec {
        tag: u16::from_be_bytes([x.data[0], x.data[1]]),
        alg: x.data[2],
        dt: x.data[3],
        digest: x.data[4..].to_vec(),
    })
}

impl DsRec {
    pub fn matches(&self, owner: &DnsName, k: &DnsKey) -> bool {
        if self.tag != k.tag || self.alg != k.alg {
            return false;
        }
        let mut msg = Vec::with_capacity(owner.len() + k.rdata.len());
        msg.extend_from_slice(owner.as_bytes());
        msg.extend_from_slice(&k.rdata);
        ds_digest(self.dt, &msg).is_some_and(|got| got == self.digest)
    }
}

/// Reports whether an NSEC or NSEC3 type bitmap lists `t`.
pub fn type_bitmap(mut bm: &[u8], t: u16) -> bool {
    while bm.len() >= 2 {
        let win = bm[0];
        let l = bm[1] as usize;
        if !(1..=32).contains(&l) || bm.len() < 2 + l {
            return false;
        }
        if ((t >> 8) as u8) == win {
            let i = ((t & 0xFF) as usize) / 8;
            return i < l && (bm[2 + i] & (0x80 >> (t % 8))) != 0;
        }
        bm = &bm[2 + l..];
    }
    false
}

#[derive(Clone, Debug)]
pub struct NsecRec {
    pub owner: DnsName,
    pub next: DnsName,
    pub types: Vec<u8>,
}

pub fn parse_nsec(x: &Rr) -> Option<NsecRec> {
    if x.typ != TYPE_NSEC {
        return None;
    }
    let (next, end) = read_name(&x.data, 0).ok()?;
    Some(NsecRec {
        owner: x.name.clone(),
        next,
        types: x.data[end..].to_vec(),
    })
}

impl NsecRec {
    pub fn covers(&self, n: &DnsName) -> bool {
        let after = self.owner.canon_cmp(n).is_lt();
        let before = n.canon_cmp(&self.next).is_lt();
        if self.owner.canon_cmp(&self.next).is_lt() {
            after && before
        } else {
            after || before
        }
    }
}

#[derive(Clone, Debug)]
pub struct Nsec3Rec {
    pub owner: DnsName,
    pub zone: DnsName,
    pub hash: Vec<u8>,
    pub next: Vec<u8>,
    pub alg: u8,
    pub flags: u8,
    pub iter: u16,
    pub salt: Vec<u8>,
    pub types: Vec<u8>,
}

pub fn parse_nsec3(x: &Rr) -> Option<Nsec3Rec> {
    let d = &x.data;
    if x.typ != TYPE_NSEC3 || d.len() < 5 || x.name.len() < 2 {
        return None;
    }
    let sl = d[4] as usize;
    if d.len() < 6 + sl {
        return None;
    }
    let hl = d[5 + sl] as usize;
    if d.len() < 6 + sl + hl || hl == 0 {
        return None;
    }
    let name_bytes = x.name.as_bytes();
    let label_len = name_bytes[0] as usize;
    if 1 + label_len > name_bytes.len() {
        return None;
    }
    let label = std::str::from_utf8(&name_bytes[1..1 + label_len])
        .ok()?
        .to_ascii_uppercase();
    let h = BASE32HEX_NOPAD.decode(label.as_bytes()).ok()?;
    if h.len() != hl {
        return None;
    }
    Some(Nsec3Rec {
        owner: x.name.clone(),
        zone: x.name.parent()?,
        hash: h,
        alg: d[0],
        flags: d[1],
        iter: u16::from_be_bytes([d[2], d[3]]),
        salt: d[5..5 + sl].to_vec(),
        next: d[6 + sl..6 + sl + hl].to_vec(),
        types: d[6 + sl + hl..].to_vec(),
    })
}

impl Nsec3Rec {
    pub fn covers(&self, h: &[u8]) -> bool {
        let after = self.hash.as_slice() < h;
        let before = h < self.next.as_slice();
        if self.hash.as_slice() < self.next.as_slice() {
            after && before
        } else {
            after || before
        }
    }
}

/// RFC 5155 Section 5: iterated SHA-1 over the name and salt.
pub fn nsec3_hash(n: &DnsName, salt: &[u8], iter: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(n.len().max(20) + salt.len());
    buf.extend_from_slice(n.as_bytes());
    buf.extend_from_slice(salt);
    let mut h = digest(&SHA1_FOR_LEGACY_USE_ONLY, &buf);
    for _ in 0..iter {
        buf.clear();
        buf.extend_from_slice(h.as_ref());
        buf.extend_from_slice(salt);
        h = digest(&SHA1_FOR_LEGACY_USE_ONLY, &buf);
    }
    h.as_ref().to_vec()
}

pub struct Budget {
    pub sigs: i32,
    pub hashes: i32,
}

impl Budget {
    pub fn new() -> Self {
        Self {
            sigs: 64,
            hashes: 128,
        }
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::new()
    }
}

/// Canonical rdata (RFC 4034 6.2).
pub fn canon_rdata(x: &Rr) -> Vec<u8> {
    let d = &x.data;
    match x.typ {
        35 => {
            // NAPTR: order, preference, three strings, replacement
            let mut o = 4usize;
            for _ in 0..3 {
                if o >= d.len() {
                    break;
                }
                o += 1 + (d[o] as usize);
            }
            if o < d.len()
                && let Ok((n, end)) = read_name(d, o)
                && end == d.len()
            {
                let mut out = Vec::with_capacity(o + n.len());
                out.extend_from_slice(&d[..o]);
                out.extend_from_slice(n.as_bytes());
                return out;
            }
        }
        26 => {
            // PX: preference, two names
            if let Ok((n1, o)) = read_name(d, 2)
                && let Ok((n2, end)) = read_name(d, o)
                && end == d.len()
            {
                let mut out = Vec::with_capacity(2 + n1.len() + n2.len());
                out.extend_from_slice(&d[..2]);
                out.extend_from_slice(n1.as_bytes());
                out.extend_from_slice(n2.as_bytes());
                return out;
            }
        }
        _ => {}
    }
    d.clone()
}

/// Builds what an RRSIG signs (RFC 4034 3.1.8.1).
pub fn signed_data(s: &SigRec, set: &[Rr]) -> Vec<u8> {
    let mut owner = set[0].name.clone();
    if (s.labels as usize) < owner.owner_labels() {
        owner = owner.ancestor(s.labels as usize).wildcard_of();
    }
    let mut rds: Vec<Vec<u8>> = set.iter().map(canon_rdata).collect();
    rds.sort();
    let mut buf = s.head.clone();
    for (i, rd) in rds.iter().enumerate() {
        if i > 0 && rd == &rds[i - 1] {
            continue;
        }
        buf.extend_from_slice(owner.as_bytes());
        buf.extend_from_slice(&set[0].typ.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.extend_from_slice(&s.orig_ttl.to_be_bytes());
        buf.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        buf.extend_from_slice(rd);
    }
    buf
}

pub fn time_valid(s: &SigRec, now_unix: i64) -> u16 {
    let t = now_unix as u32;
    if (t.wrapping_add(300).wrapping_sub(s.inc) as i32) < 0 {
        return EDE_SIG_NOT_YET_VALID;
    }
    if (s.exp.wrapping_sub(t) as i32) < 0 {
        return EDE_SIG_EXPIRED;
    }
    0
}

pub fn verify_set(
    set: &[Rr],
    sigs: &[Rr],
    signer: &DnsName,
    keys: &[DnsKey],
    now_unix: i64,
    b: &mut Budget,
) -> Verdict {
    if set.is_empty() {
        return v_bogus(EDE_BOGUS, "empty record set");
    }
    let owner = &set[0].name;
    let typ = set[0].typ;
    if sigs.is_empty() {
        return v_bogus(
            EDE_RRSIGS_MISSING,
            format!("no signature for {} {}", owner, type_name(typ)),
        );
    }
    let mut why = v_bogus(
        EDE_DNSKEY_MISSING,
        format!("no key of {} signed {} {}", signer, owner, type_name(typ)),
    );
    let mut tried = 0usize;
    for x in sigs {
        let Some(s) = parse_sig(x) else { continue };
        if s.covered != typ || &s.signer != signer || (s.labels as usize) > owner.owner_labels() {
            continue;
        }
        if !supported_algorithm(s.alg) {
            continue;
        }
        let e = time_valid(&s, now_unix);
        if e != 0 {
            let reason = if e == EDE_SIG_EXPIRED {
                "expired"
            } else {
                "not yet valid"
            };
            why = v_bogus(
                e,
                format!(
                    "signature on {} {} by key {} is {}",
                    owner,
                    type_name(typ),
                    s.tag,
                    reason
                ),
            );
            continue;
        }
        tried += 1;
        if tried > 8 {
            break;
        }
        let data = signed_data(&s, set);
        for k in keys {
            if k.tag != s.tag
                || k.alg != s.alg
                || (k.flags & KEY_ZONE) == 0
                || (k.flags & KEY_REVOKE) != 0
            {
                continue;
            }
            b.sigs -= 1;
            if b.sigs < 0 {
                return v_bogus(EDE_BOGUS, "too many signatures to check");
            }
            if verify_algorithm(s.alg, &k.pub_key, &data, &s.sig) {
                return v_secure();
            }
            why = v_bogus(
                EDE_BOGUS,
                format!(
                    "signature on {} {} by key {} does not verify",
                    owner,
                    type_name(typ),
                    s.tag
                ),
            );
        }
    }
    why
}

pub fn signer_of(sigs: &[Rr], typ: u16) -> Option<DnsName> {
    for x in sigs {
        if let Some(s) = parse_sig(x)
            && s.covered == typ
        {
            return Some(s.signer);
        }
    }
    None
}

pub fn sig_labels(sigs: &[Rr], typ: u16) -> Option<usize> {
    for x in sigs {
        if let Some(s) = parse_sig(x)
            && s.covered == typ
        {
            return Some(s.labels as usize);
        }
    }
    None
}

pub fn group_rrs(rrs: &[Rr]) -> Vec<Vec<Rr>> {
    let mut out: Vec<Vec<Rr>> = Vec::new();
    let mut idx: HashMap<CacheKey, usize> = HashMap::new();
    for x in rrs {
        let k = CacheKey {
            name: x.name.clone(),
            typ: x.typ,
        };
        if let Some(&i) = idx.get(&k) {
            out[i].push(x.clone());
        } else {
            idx.insert(k, out.len());
            out.push(vec![x.clone()]);
        }
    }
    out
}

pub fn covering(rrs: &[Rr], owner: &DnsName, typ: u16) -> Vec<Rr> {
    rrs.iter()
        .filter(|x| {
            x.typ == TYPE_RRSIG
                && &x.name == owner
                && x.data.len() >= 2
                && u16::from_be_bytes([x.data[0], x.data[1]]) == typ
        })
        .cloned()
        .collect()
}

pub fn signer_zone(proof: &[Rr]) -> Option<DnsName> {
    for x in proof {
        if let Some(s) = parse_sig(x)
            && (s.covered == TYPE_NSEC || s.covered == TYPE_NSEC3 || s.covered == TYPE_SOA)
        {
            return Some(s.signer);
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ZoneKind {
    Secure,
    Inside,
    Insecure,
    Bogus,
}

#[derive(Clone, Debug)]
pub struct ZoneState {
    pub kind: ZoneKind,
    pub keys: Vec<DnsKey>,
    pub v: Verdict,
    pub exp: i64,
}

/// Built-in root trust anchors: KSK-2017 and KSK-2024 (RFC 9718).
pub const ROOT_ANCHORS: &[&str] = &[
    ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    ". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
];

pub fn parse_anchors(lines: &[String]) -> Result<HashMap<DnsName, Vec<DsRec>>, String> {
    let mut out: HashMap<DnsName, Vec<DsRec>> = HashMap::new();
    for line in lines {
        let stripped = match line.find(';') {
            Some(i) => &line[..i],
            None => line.as_str(),
        };
        let fields: Vec<&str> = stripped.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let owner = parse_name(fields[0])?;
        let mut idx = 1usize;
        while idx < fields.len() && !fields[idx].eq_ignore_ascii_case("DS") {
            if fields[idx].parse::<i64>().is_err() && !fields[idx].eq_ignore_ascii_case("IN") {
                return Err(format!(
                    "trust anchor {line:?}: only DS records are accepted"
                ));
            }
            idx += 1;
        }
        if fields.len().saturating_sub(idx) < 5 {
            return Err(format!("bad trust anchor {line:?}"));
        }
        let tag: u16 = fields[idx + 1]
            .parse()
            .map_err(|_| format!("bad trust anchor {line:?}"))?;
        let alg: u8 = fields[idx + 2]
            .parse()
            .map_err(|_| format!("bad trust anchor {line:?}"))?;
        let dt: u8 = fields[idx + 3]
            .parse()
            .map_err(|_| format!("bad trust anchor {line:?}"))?;
        let hex_str = fields[idx + 4..].concat();
        let dg = data_encoding::HEXLOWER_PERMISSIVE
            .decode(hex_str.as_bytes())
            .map_err(|_| format!("bad trust anchor {line:?}"))?;
        if ds_digest_len(dt) != Some(dg.len()) {
            return Err(format!("bad trust anchor {line:?}"));
        }
        out.entry(owner).or_default().push(DsRec {
            tag,
            alg,
            dt,
            digest: dg,
        });
    }
    if out.is_empty() {
        return Err("no trust anchors".to_string());
    }
    Ok(out)
}

pub fn load_anchors(path: &str) -> Result<HashMap<DnsName, Vec<DsRec>>, String> {
    if path.is_empty() {
        let lines: Vec<String> = ROOT_ANCHORS.iter().map(|s| (*s).to_string()).collect();
        return parse_anchors(&lines);
    }
    let content = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let lines: Vec<String> = content.lines().map(ToOwned::to_owned).collect();
    parse_anchors(&lines).map_err(|e| format!("{path}: {e}"))
}

pub struct Validator {
    pub anchors: HashMap<DnsName, Vec<DsRec>>,
    nta: ArcSwap<Vec<DnsName>>,
    zones: Mutex<HashMap<DnsName, ZoneState>>,
    pub epoch: AtomicU64,
    pub n_secure: AtomicU64,
    pub n_insecure: AtomicU64,
    pub n_bogus: AtomicU64,
}

impl Validator {
    pub fn new(anchors: HashMap<DnsName, Vec<DsRec>>, nta: Vec<DnsName>) -> Self {
        Self {
            anchors,
            nta: ArcSwap::from_pointee(nta),
            zones: Mutex::new(HashMap::new()),
            epoch: AtomicU64::new(0),
            n_secure: AtomicU64::new(0),
            n_insecure: AtomicU64::new(0),
            n_bogus: AtomicU64::new(0),
        }
    }

    pub fn set_nta(&self, nta: Vec<DnsName>) {
        self.nta.store(std::sync::Arc::new(nta));
    }

    pub fn under_nta(&self, n: &DnsName) -> bool {
        self.nta.load().iter().any(|z| n.is_sub(z))
    }

    pub fn memo(&self, n: &DnsName) -> Option<ZoneState> {
        let mut guard = self.zones.lock().unwrap();
        let z = guard.get(n)?.clone();
        if z.exp <= unix_now() {
            guard.remove(n);
            return None;
        }
        Some(z)
    }

    pub fn remember(&self, n: DnsName, mut z: ZoneState, ttl: i64) {
        let mut ttl = ttl.clamp(5, 3600);
        if z.kind == ZoneKind::Bogus {
            ttl = ttl.min(60);
        }
        z.exp = unix_now() + ttl;
        let mut guard = self.zones.lock().unwrap();
        if guard.len() > 100_000 {
            guard.clear();
        }
        guard.insert(n, z);
    }

    pub fn flush(&self) {
        self.zones.lock().unwrap().clear();
        self.epoch.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn min_ttl(rrs: &[Rr]) -> u32 {
    rrs.iter().map(|x| x.ttl).min().unwrap_or(3600)
}

pub fn first_positive<'a>(
    res: &'a ResolveResult,
    owner: &DnsName,
    typ: u16,
) -> Option<&'a CachedEntry> {
    for p in &res.parts {
        if &p.owner == owner && p.typ == typ && !p.e.neg && !p.e.rrs.is_empty() {
            return Some(&p.e);
        }
    }
    None
}

pub fn no_type(types: &[u8], n: &DnsName, zone: &DnsName, qtype: u16) -> bool {
    if type_bitmap(types, qtype) || type_bitmap(types, TYPE_CNAME) {
        return false;
    }
    let deleg = type_bitmap(types, TYPE_NS) && !type_bitmap(types, TYPE_SOA) && n != zone;
    if qtype == TYPE_DS {
        return !type_bitmap(types, TYPE_SOA) || n.is_root();
    }
    !deleg
}

pub struct VCtx<'a> {
    pub r: &'a Resolver,
    pub v: &'a Validator,
    pub rc: ReqCtx,
    pub b: Budget,
    pub now_unix: i64,
}

impl<'a> VCtx<'a> {
    pub fn new(r: &'a Resolver, v: &'a Validator) -> Self {
        Self {
            r,
            v,
            rc: ReqCtx::new(CLIENT_TIMEOUT, QUERY_BUDGET),
            b: Budget::new(),
            now_unix: unix_now(),
        }
    }

    pub async fn validate(&mut self, res: &ResolveResult) -> Verdict {
        let mut out = Verdict::default();
        for p in &res.parts {
            let vd = self.part(p).await;
            out = worse(out, vd);
            if out.st == SecState::Bogus {
                break;
            }
        }
        match out.st {
            SecState::Secure => {
                self.v.n_secure.fetch_add(1, Ordering::Relaxed);
            }
            SecState::Insecure => {
                self.v.n_insecure.fetch_add(1, Ordering::Relaxed);
            }
            SecState::Bogus => {
                self.v.n_bogus.fetch_add(1, Ordering::Relaxed);
            }
            SecState::None => {}
        }
        out
    }

    async fn part(&mut self, p: &Part) -> Verdict {
        let epoch = self.v.epoch.load(Ordering::Relaxed);
        if let Some(m) = p.e.orig.memo.load_full()
            && m.exp > self.now_unix
            && m.epoch == epoch
        {
            return m.verdict.clone();
        }
        let (mut vd, mut exp) = if p.e.neg {
            self.negative(p).await
        } else {
            self.positive(p).await
        };
        if vd.st == SecState::None {
            vd = v_insecure("not validated");
        }
        if vd.st == SecState::Bogus {
            exp = exp.min(self.now_unix + 60);
        }
        p.e.orig.memo.store(Some(std::sync::Arc::new(VerdictMemo {
            verdict: vd.clone(),
            exp,
            epoch,
        })));
        vd
    }

    async fn keys_for(&mut self, zone: &DnsName, dss: &[DsRec]) -> ZoneState {
        let mut usable = Vec::new();
        let mut best = 0u8;
        for d in dss {
            if supported_algorithm(d.alg) && ds_digest_len(d.dt).is_some() {
                best = best.max(d.dt);
                usable.push(d.clone());
            }
        }
        if usable.is_empty() {
            return ZoneState {
                kind: ZoneKind::Insecure,
                keys: Vec::new(),
                v: v_insecure(format!(
                    "{zone} is signed only with algorithms Peyk does not support"
                )),
                exp: 0,
            };
        }
        if best > 1 {
            usable.retain(|d| d.dt != 1);
        }
        let res = self.r.resolve(&mut self.rc, zone, TYPE_DNSKEY, 1).await;
        let Some(e) = first_positive(&res, zone, TYPE_DNSKEY) else {
            if res.rcode == RC_SERVFAIL {
                return ZoneState {
                    kind: ZoneKind::Bogus,
                    keys: Vec::new(),
                    v: v_bogus(
                        EDE_INDETERMINATE,
                        format!("could not fetch the DNSKEY set of {zone}"),
                    ),
                    exp: 0,
                };
            }
            return ZoneState {
                kind: ZoneKind::Bogus,
                keys: Vec::new(),
                v: v_bogus(
                    EDE_DNSKEY_MISSING,
                    format!("{zone} has a DS record but no DNSKEY set"),
                ),
                exp: 0,
            };
        };
        let mut keys = Vec::new();
        let mut sep = Vec::new();
        for x in &e.rrs {
            if let Some(k) = parse_key(x)
                && (k.flags & KEY_ZONE) != 0
                && (k.flags & KEY_REVOKE) == 0
            {
                if usable.iter().any(|d| d.matches(zone, &k)) {
                    sep.push(k.clone());
                }
                keys.push(k);
            }
        }
        if sep.is_empty() {
            return ZoneState {
                kind: ZoneKind::Bogus,
                keys: Vec::new(),
                v: v_bogus(
                    EDE_DNSKEY_MISSING,
                    format!("no DNSKEY of {zone} matches its DS records"),
                ),
                exp: 0,
            };
        }
        let vd = verify_set(&e.rrs, &e.sigs, zone, &sep, self.now_unix, &mut self.b);
        if vd.st != SecState::Secure {
            return ZoneState {
                kind: ZoneKind::Bogus,
                keys: Vec::new(),
                v: vd,
                exp: 0,
            };
        }
        ZoneState {
            kind: ZoneKind::Secure,
            keys,
            v: v_secure(),
            exp: min_ttl(&e.rrs) as i64,
        }
    }

    async fn zone_for(&mut self, target: &DnsName) -> (Option<DnsName>, ZoneState) {
        if self.v.under_nta(target) {
            return (
                None,
                ZoneState {
                    kind: ZoneKind::Insecure,
                    keys: Vec::new(),
                    v: v_insecure("negative trust anchor"),
                    exp: 0,
                },
            );
        }
        if self.r.forward_for(target).is_some() {
            return (
                None,
                ZoneState {
                    kind: ZoneKind::Insecure,
                    keys: Vec::new(),
                    v: v_insecure("forward zone"),
                    exp: 0,
                },
            );
        }
        let mut anchor: Option<DnsName> = None;
        let mut cur = Some(target.clone());
        while let Some(n) = cur {
            if self.v.anchors.contains_key(&n) {
                anchor = Some(n);
                break;
            }
            cur = n.parent();
        }
        let Some(anchor) = anchor else {
            return (
                None,
                ZoneState {
                    kind: ZoneKind::Insecure,
                    keys: Vec::new(),
                    v: v_insecure("no trust anchor above it"),
                    exp: 0,
                },
            );
        };
        let z = match self.v.memo(&anchor) {
            Some(z) => z,
            None => {
                let dss = self.v.anchors[&anchor].clone();
                let z = self.keys_for(&anchor, &dss).await;
                let ttl = z.exp;
                self.v.remember(anchor.clone(), z.clone(), ttl);
                z
            }
        };
        if z.kind != ZoneKind::Secure {
            return (Some(anchor), z);
        }
        let mut zone = anchor.clone();
        let mut keys = z.keys;
        let anchor_labels = anchor.label_count();
        let target_labels = target.label_count();
        for k in (anchor_labels + 1)..=target_labels {
            let n = target.ancestor(k);
            let st = match self.v.memo(&n) {
                Some(st) => st,
                None => {
                    let (st, ttl) = self.step(&n, &zone, &keys).await;
                    self.v.remember(n.clone(), st.clone(), ttl);
                    st
                }
            };
            match st.kind {
                ZoneKind::Secure => {
                    zone = n;
                    keys = st.keys;
                }
                ZoneKind::Inside => {}
                _ => return (Some(n), st),
            }
        }
        (
            Some(zone),
            ZoneState {
                kind: ZoneKind::Secure,
                keys,
                v: v_secure(),
                exp: 0,
            },
        )
    }

    async fn step(&mut self, n: &DnsName, parent: &DnsName, keys: &[DnsKey]) -> (ZoneState, i64) {
        let res = self.r.resolve(&mut self.rc, n, TYPE_DS, 1).await;
        if res.rcode == RC_SERVFAIL {
            return (
                ZoneState {
                    kind: ZoneKind::Bogus,
                    keys: Vec::new(),
                    v: v_bogus(
                        EDE_INDETERMINATE,
                        format!("could not get the DS records of {n}"),
                    ),
                    exp: 0,
                },
                5,
            );
        }
        if let Some(e) = first_positive(&res, n, TYPE_DS) {
            let vd = self.check_set(e, parent, keys);
            if vd.st != SecState::Secure {
                return (
                    ZoneState {
                        kind: ZoneKind::Bogus,
                        keys: Vec::new(),
                        v: vd,
                        exp: 0,
                    },
                    60,
                );
            }
            let dss: Vec<DsRec> = e.rrs.iter().filter_map(parse_ds).collect();
            let z = self.keys_for(n, &dss).await;
            let mut ttl = min_ttl(&e.rrs) as i64;
            if z.exp > 0 {
                ttl = ttl.min(z.exp);
            }
            return (z, ttl);
        }
        if res.parts.is_empty() {
            return (
                ZoneState {
                    kind: ZoneKind::Bogus,
                    keys: Vec::new(),
                    v: v_bogus(EDE_BOGUS, format!("odd answer to the DS query for {n}")),
                    exp: 0,
                },
                60,
            );
        }
        let p = &res.parts[0];
        let ttl = min_ttl(&p.e.rrs) as i64;
        if !p.e.neg {
            if p.typ != TYPE_CNAME || &p.owner != n {
                return (
                    ZoneState {
                        kind: ZoneKind::Bogus,
                        keys: Vec::new(),
                        v: v_bogus(EDE_BOGUS, format!("odd answer to the DS query for {n}")),
                        exp: 0,
                    },
                    60,
                );
            }
            return (
                ZoneState {
                    kind: ZoneKind::Inside,
                    keys: Vec::new(),
                    v: Verdict::default(),
                    exp: 0,
                },
                ttl,
            );
        }
        let (kind, vd) = self.deny_ds(n, parent, keys, &p.e);
        match vd.st {
            SecState::Secure => {
                let v = if kind == ZoneKind::Insecure {
                    v_insecure(format!("{n} is an unsigned delegation"))
                } else {
                    Verdict::default()
                };
                (
                    ZoneState {
                        kind,
                        keys: Vec::new(),
                        v,
                        exp: 0,
                    },
                    ttl,
                )
            }
            SecState::Insecure => (
                ZoneState {
                    kind: ZoneKind::Insecure,
                    keys: Vec::new(),
                    v: vd,
                    exp: 0,
                },
                ttl,
            ),
            _ => (
                ZoneState {
                    kind: ZoneKind::Bogus,
                    keys: Vec::new(),
                    v: vd,
                    exp: 0,
                },
                60,
            ),
        }
    }

    fn check_set(&mut self, e: &CachedEntry, zone: &DnsName, keys: &[DnsKey]) -> Verdict {
        verify_set(&e.rrs, &e.sigs, zone, keys, self.now_unix, &mut self.b)
    }

    fn proof_sets(
        &mut self,
        proof: &[Rr],
        soa: &[Rr],
        zone: &DnsName,
        keys: &[DnsKey],
    ) -> Result<(Vec<NsecRec>, Vec<Nsec3Rec>), Verdict> {
        let mut nsecs = Vec::new();
        let mut n3s = Vec::new();
        if !soa.is_empty() {
            let vd = verify_set(
                soa,
                &covering(proof, &soa[0].name, TYPE_SOA),
                zone,
                keys,
                self.now_unix,
                &mut self.b,
            );
            if vd.st != SecState::Secure {
                return Err(vd);
            }
        }
        for set in group_rrs(proof) {
            let t = set[0].typ;
            if t != TYPE_NSEC && t != TYPE_NSEC3 {
                continue;
            }
            if !set[0].name.is_sub(zone) {
                continue;
            }
            let vd = verify_set(
                &set,
                &covering(proof, &set[0].name, t),
                zone,
                keys,
                self.now_unix,
                &mut self.b,
            );
            if vd.st != SecState::Secure {
                return Err(vd);
            }
            for x in &set {
                if t == TYPE_NSEC {
                    if let Some(s) = parse_nsec(x) {
                        nsecs.push(s);
                    }
                } else if let Some(s) = parse_nsec3(x)
                    && &s.zone == zone
                {
                    n3s.push(s);
                }
            }
        }
        Ok((nsecs, n3s))
    }

    fn deny_ds(
        &mut self,
        n: &DnsName,
        zone: &DnsName,
        keys: &[DnsKey],
        e: &CachedEntry,
    ) -> (ZoneKind, Verdict) {
        if e.proof.is_empty() {
            return (
                ZoneKind::Bogus,
                v_bogus(
                    EDE_NSEC_MISSING,
                    format!("no proof that {n} has no DS record"),
                ),
            );
        }
        let Some(signer) = signer_zone(&e.proof) else {
            return (
                ZoneKind::Bogus,
                v_bogus(
                    EDE_BOGUS,
                    format!("the proof that {n} has no DS record is not signed by {zone}"),
                ),
            );
        };
        if &signer != zone {
            return (
                ZoneKind::Bogus,
                v_bogus(
                    EDE_BOGUS,
                    format!("the proof that {n} has no DS record is not signed by {zone}"),
                ),
            );
        }
        let (nsecs, n3s) = match self.proof_sets(&e.proof, &e.rrs, zone, keys) {
            Ok(v) => v,
            Err(vd) => return (ZoneKind::Bogus, vd),
        };
        for s in &nsecs {
            if &s.owner == n {
                if type_bitmap(&s.types, TYPE_DS) {
                    return (
                        ZoneKind::Bogus,
                        v_bogus(
                            EDE_BOGUS,
                            format!("the NSEC record says {n} has a DS record"),
                        ),
                    );
                }
                if type_bitmap(&s.types, TYPE_SOA) && n != zone {
                    return (
                        ZoneKind::Bogus,
                        v_bogus(
                            EDE_BOGUS,
                            format!("NSEC from the zone {n} itself cannot deny its DS record"),
                        ),
                    );
                }
                if type_bitmap(&s.types, TYPE_NS) {
                    return (ZoneKind::Insecure, v_secure());
                }
                return (ZoneKind::Inside, v_secure());
            }
            if s.covers(n) {
                if &s.owner != zone
                    && n.is_sub(&s.owner)
                    && type_bitmap(&s.types, TYPE_NS)
                    && !type_bitmap(&s.types, TYPE_SOA)
                {
                    return (ZoneKind::Insecure, v_secure());
                }
                return (ZoneKind::Inside, v_secure());
            }
        }
        if !n3s.is_empty() {
            return self.nsec3_deny_ds(n, &n3s);
        }
        (
            ZoneKind::Bogus,
            v_bogus(EDE_NSEC_MISSING, format!("nothing in the proof covers {n}")),
        )
    }

    fn nsec3_params(&self, n3s: &[Nsec3Rec]) -> Result<(), Verdict> {
        let p = &n3s[0];
        for s in n3s {
            if s.alg != p.alg || s.iter != p.iter || s.salt != p.salt {
                return Err(v_bogus(EDE_BOGUS, "NSEC3 records with mixed parameters"));
            }
        }
        if p.alg != 1 {
            return Err(v_insecure("unknown NSEC3 hash algorithm"));
        }
        if p.iter > MAX_NSEC3_ITERATIONS {
            return Err(Verdict {
                st: SecState::Insecure,
                ede: EDE_NSEC3_ITERATIONS,
                why: format!("NSEC3 with {} iterations", p.iter),
            });
        }
        Ok(())
    }

    fn hash_nsec3(&mut self, n: &DnsName, p: &Nsec3Rec) -> Option<Vec<u8>> {
        self.b.hashes -= 1;
        if self.b.hashes < 0 {
            return None;
        }
        Some(nsec3_hash(n, &p.salt, p.iter))
    }

    fn n3_match<'b>(
        &mut self,
        n: &DnsName,
        n3s: &'b [Nsec3Rec],
    ) -> Result<Option<&'b Nsec3Rec>, ()> {
        let h = self.hash_nsec3(n, &n3s[0]).ok_or(())?;
        Ok(n3s.iter().find(|r| r.hash == h))
    }

    fn n3_cover<'b>(
        &mut self,
        n: &DnsName,
        n3s: &'b [Nsec3Rec],
    ) -> Result<Option<&'b Nsec3Rec>, ()> {
        let h = self.hash_nsec3(n, &n3s[0]).ok_or(())?;
        Ok(n3s.iter().find(|r| r.covers(&h)))
    }

    fn closest_encloser<'b>(
        &mut self,
        n: &DnsName,
        zone: &DnsName,
        n3s: &'b [Nsec3Rec],
    ) -> Option<(DnsName, DnsName, &'b Nsec3Rec)> {
        let mut cand_opt = n.parent();
        while let Some(cand) = cand_opt {
            if !cand.is_sub(zone) {
                break;
            }
            let m = self.n3_match(&cand, n3s).ok()?;
            let Some(m) = m else {
                cand_opt = cand.parent();
                continue;
            };
            if type_bitmap(&m.types, TYPE_DNAME)
                || (type_bitmap(&m.types, TYPE_NS) && !type_bitmap(&m.types, TYPE_SOA))
            {
                return None;
            }
            let nc = n.ancestor(cand.label_count() + 1);
            let cv = self.n3_cover(&nc, n3s).ok()??;
            return Some((cand, nc, cv));
        }
        None
    }

    fn nsec3_deny_ds(&mut self, n: &DnsName, n3s: &[Nsec3Rec]) -> (ZoneKind, Verdict) {
        if let Err(vd) = self.nsec3_params(n3s) {
            return (ZoneKind::Insecure, vd);
        }
        let zone = &n3s[0].zone;
        let Ok(m) = self.n3_match(n, n3s) else {
            return (ZoneKind::Bogus, v_bogus(EDE_BOGUS, "too many NSEC3 hashes"));
        };
        if let Some(m) = m {
            if type_bitmap(&m.types, TYPE_DS) {
                return (
                    ZoneKind::Bogus,
                    v_bogus(
                        EDE_BOGUS,
                        format!("the NSEC3 record says {n} has a DS record"),
                    ),
                );
            }
            if type_bitmap(&m.types, TYPE_SOA) && n != zone {
                return (
                    ZoneKind::Bogus,
                    v_bogus(
                        EDE_BOGUS,
                        format!("NSEC3 from the zone {n} itself cannot deny its DS record"),
                    ),
                );
            }
            if type_bitmap(&m.types, TYPE_NS) {
                return (ZoneKind::Insecure, v_secure());
            }
            return (ZoneKind::Inside, v_secure());
        }
        let Some((_, _, cover)) = self.closest_encloser(n, zone, n3s) else {
            return (
                ZoneKind::Bogus,
                v_bogus(
                    EDE_NSEC_MISSING,
                    format!("no NSEC3 proof that {n} has no DS record"),
                ),
            );
        };
        if cover.flags & 1 != 0 {
            return (ZoneKind::Insecure, v_secure());
        }
        (ZoneKind::Inside, v_secure())
    }

    fn sig_expiry(&self, sigs: &[Rr]) -> i64 {
        let mut exp = self.now_unix + 3600;
        for x in sigs {
            if let Some(s) = parse_sig(x) {
                let left = (s.exp.wrapping_sub(self.now_unix as u32) as i32) as i64;
                exp = exp.min(self.now_unix + left.max(0));
            }
        }
        exp
    }

    async fn positive(&mut self, p: &Part) -> (Verdict, i64) {
        let e = &p.e;
        let set = &e.rrs;
        let owner = &set[0].name;
        let typ = set[0].typ;
        let mut exp = self.now_unix + (min_ttl(set) as i64);
        if typ == TYPE_RRSIG {
            return (v_insecure("RRSIG records are not signed themselves"), exp);
        }
        let signer = signer_of(&e.sigs, typ);
        if signer.is_none()
            && typ == TYPE_CNAME
            && let Some(s) = signer_of(&e.proof, TYPE_DNAME)
        {
            if !owner.is_sub(&s) {
                return (
                    v_bogus(
                        EDE_BOGUS,
                        format!("DNAME for {owner} signed by {s}, which is outside it"),
                    ),
                    exp,
                );
            }
            let (zone_opt, z) = self.zone_for(&s).await;
            match z.kind {
                ZoneKind::Insecure | ZoneKind::Bogus => return (z.v, exp),
                _ => {
                    if zone_opt.as_ref() != Some(&s) {
                        return (
                            v_bogus(
                                EDE_BOGUS,
                                format!("DNAME signed by {s}, which is not a signed zone"),
                            ),
                            exp,
                        );
                    }
                }
            }
            let zone = zone_opt.unwrap();
            let vd = self.dname(e, &zone, &z.keys);
            return (vd, exp.min(self.sig_expiry(&e.proof)));
        }

        let mut where_name = if typ == TYPE_DS {
            owner.parent().unwrap_or_else(DnsName::root)
        } else {
            owner.clone()
        };
        if let Some(ref s) = signer {
            if !where_name.is_sub(s) {
                return (
                    v_bogus(
                        EDE_BOGUS,
                        format!("{s} signed {owner} {}, which is outside it", type_name(typ)),
                    ),
                    exp,
                );
            }
            where_name = s.clone();
        }
        let (zone_opt, z) = self.zone_for(&where_name).await;
        match z.kind {
            ZoneKind::Insecure | ZoneKind::Bogus => return (z.v, exp),
            _ => {}
        }
        if let Some(ref s) = signer {
            if zone_opt.as_ref() != Some(s) {
                return (
                    v_bogus(
                        EDE_BOGUS,
                        format!(
                            "{owner} {} is signed by {s}, which is not a signed zone",
                            type_name(typ)
                        ),
                    ),
                    exp,
                );
            }
        } else {
            let zname = zone_opt.unwrap_or_else(DnsName::root);
            return (
                v_bogus(
                    EDE_RRSIGS_MISSING,
                    format!(
                        "{owner} {} is not signed, but {zname} is a signed zone",
                        type_name(typ)
                    ),
                ),
                exp,
            );
        }
        let zone = zone_opt.unwrap();
        let vd = verify_set(set, &e.sigs, &zone, &z.keys, self.now_unix, &mut self.b);
        if vd.st != SecState::Secure {
            return (vd, exp);
        }
        exp = exp.min(self.sig_expiry(&e.sigs));
        if let Some(l) = sig_labels(&e.sigs, typ)
            && l < owner.owner_labels()
        {
            let vd = self.wildcard_proof(owner, l, &zone, &z.keys, &e.proof);
            if vd.st != SecState::Secure {
                return (vd, exp);
            }
        }
        (v_secure(), exp)
    }

    fn dname(&mut self, e: &CachedEntry, zone: &DnsName, keys: &[DnsKey]) -> Verdict {
        let cn = &e.rrs[0];
        for set in group_rrs(&e.proof) {
            let d = &set[0];
            if d.typ != TYPE_DNAME
                || set.len() != 1
                || !cn.name.is_sub(&d.name)
                || cn.name == d.name
            {
                continue;
            }
            let Ok((target, _)) = read_name(&d.data, 0) else {
                continue;
            };
            let Some(prefix) = cn.name.prefix_relative_to(&d.name) else {
                continue;
            };
            let mut synth = Vec::with_capacity(prefix.len() + target.len());
            synth.extend_from_slice(prefix);
            synth.extend_from_slice(target.as_bytes());
            if cn.target.as_ref().map(|t| t.as_bytes()) != Some(synth.as_slice()) {
                continue;
            }
            let vd = verify_set(
                &set,
                &covering(&e.proof, &d.name, TYPE_DNAME),
                zone,
                keys,
                self.now_unix,
                &mut self.b,
            );
            if vd.st == SecState::Secure {
                return v_secure();
            }
        }
        v_bogus(EDE_RRSIGS_MISSING, "unsigned CNAME")
    }

    fn wildcard_proof(
        &mut self,
        owner: &DnsName,
        labels: usize,
        zone: &DnsName,
        keys: &[DnsKey],
        proof: &[Rr],
    ) -> Verdict {
        let ce = owner.ancestor(labels);
        let (nsecs, n3s) = match self.proof_sets(proof, &[], zone, keys) {
            Ok(v) => v,
            Err(vd) => return vd,
        };
        for s in &nsecs {
            if s.covers(owner)
                && DnsName::common_ancestor(owner, &s.owner).label_count() <= labels
                && DnsName::common_ancestor(owner, &s.next).label_count() <= labels
            {
                return v_secure();
            }
        }
        if !n3s.is_empty() {
            if let Err(vd) = self.nsec3_params(&n3s) {
                return vd;
            }
            let nc = owner.ancestor(ce.label_count() + 1);
            if let Ok(Some(_)) = self.n3_cover(&nc, &n3s) {
                return v_secure();
            }
        }
        v_bogus(
            EDE_NSEC_MISSING,
            format!("no proof that {owner} does not exist, though it was answered from a wildcard"),
        )
    }

    async fn negative(&mut self, p: &Part) -> (Verdict, i64) {
        let e = &p.e;
        let n = &p.owner;
        let qtype = p.typ;
        let mut exp = self.now_unix + (min_ttl(&e.rrs).max(5) as i64);
        let mut where_name = if qtype == TYPE_DS && !n.is_root() {
            n.parent().unwrap_or_else(DnsName::root)
        } else {
            n.clone()
        };
        let signer = signer_zone(&e.proof);
        if let Some(ref s) = signer {
            if !where_name.is_sub(s) {
                return (
                    v_bogus(
                        EDE_BOGUS,
                        format!("denial for {n} signed by {s}, which is outside it"),
                    ),
                    exp,
                );
            }
            where_name = s.clone();
        }
        let (zone_opt, z) = self.zone_for(&where_name).await;
        match z.kind {
            ZoneKind::Insecure | ZoneKind::Bogus => return (z.v, exp),
            _ => {}
        }
        let Some(ref s) = signer else {
            let zname = zone_opt.unwrap_or_else(DnsName::root);
            return (
                v_bogus(
                    EDE_NSEC_MISSING,
                    format!("no signed denial for {n}, but {zname} is a signed zone"),
                ),
                exp,
            );
        };
        let Some(ref zone) = zone_opt else {
            return (
                v_bogus(
                    EDE_BOGUS,
                    format!("denial for {n} signed by {s}, which is not a signed zone"),
                ),
                exp,
            );
        };
        if zone != s {
            return (
                v_bogus(
                    EDE_BOGUS,
                    format!("denial for {n} signed by {s}, which is not a signed zone"),
                ),
                exp,
            );
        }
        let (nsecs, n3s) = match self.proof_sets(&e.proof, &e.rrs, zone, &z.keys) {
            Ok(v) => v,
            Err(vd) => return (vd, exp),
        };
        exp = exp.min(self.sig_expiry(&e.proof));
        if !nsecs.is_empty() {
            return (self.nsec_denial(n, qtype, e.rcode, zone, &nsecs), exp);
        }
        if !n3s.is_empty() {
            return (self.nsec3_denial(n, qtype, e.rcode, zone, &n3s), exp);
        }
        (
            v_bogus(
                EDE_NSEC_MISSING,
                format!("no NSEC or NSEC3 records denying {n}"),
            ),
            exp,
        )
    }

    fn nsec_denial(
        &self,
        n: &DnsName,
        qtype: u16,
        rcode: u16,
        zone: &DnsName,
        nsecs: &[NsecRec],
    ) -> Verdict {
        let usable = |s: &NsecRec| -> bool {
            if &s.owner == n || !n.is_sub(&s.owner) {
                return true;
            }
            !type_bitmap(&s.types, TYPE_DNAME)
                && !(type_bitmap(&s.types, TYPE_NS) && !type_bitmap(&s.types, TYPE_SOA))
        };
        let cover_of =
            |x: &DnsName| -> Option<&NsecRec> { nsecs.iter().find(|s| s.covers(x) && usable(s)) };
        let match_of = |x: &DnsName| -> Option<&NsecRec> { nsecs.iter().find(|s| &s.owner == x) };

        if rcode == RC_NXDOMAIN {
            let Some(cv) = cover_of(n) else {
                return v_bogus(
                    EDE_NSEC_MISSING,
                    format!("no NSEC proves {n} does not exist"),
                );
            };
            let mut ce = DnsName::common_ancestor(n, &cv.owner);
            let c2 = DnsName::common_ancestor(n, &cv.next);
            if c2.label_count() > ce.label_count() {
                ce = c2;
            }
            if cover_of(&ce.wildcard_of()).is_none() {
                return v_bogus(
                    EDE_NSEC_MISSING,
                    format!("no NSEC proves there is no wildcard at {ce}"),
                );
            }
            return v_secure();
        }
        if let Some(m) = match_of(n) {
            if no_type(&m.types, n, zone, qtype) {
                return v_secure();
            }
            return v_bogus(
                EDE_BOGUS,
                format!("the NSEC record at {n} lists the type that was denied"),
            );
        }
        if let Some(cv) = cover_of(n) {
            if cv.next.is_sub(n) && &cv.next != n {
                return v_secure();
            }
            if qtype == TYPE_DS {
                return v_secure();
            }
            let mut ce = DnsName::common_ancestor(n, &cv.owner);
            let c2 = DnsName::common_ancestor(n, &cv.next);
            if c2.label_count() > ce.label_count() {
                ce = c2;
            }
            let wc = ce.wildcard_of();
            if let Some(w) = match_of(&wc)
                && no_type(&w.types, &wc, zone, qtype)
            {
                return v_secure();
            }
        }
        v_bogus(
            EDE_NSEC_MISSING,
            format!("no NSEC proves {n} has no {} data", type_name(qtype)),
        )
    }

    fn nsec3_denial(
        &mut self,
        n: &DnsName,
        qtype: u16,
        rcode: u16,
        zone: &DnsName,
        n3s: &[Nsec3Rec],
    ) -> Verdict {
        if let Err(vd) = self.nsec3_params(n3s) {
            return vd;
        }
        if rcode == RC_NXDOMAIN {
            let Some((ce, _, _)) = self.closest_encloser(n, zone, n3s) else {
                return v_bogus(
                    EDE_NSEC_MISSING,
                    format!("no NSEC3 closest encloser proof for {n}"),
                );
            };
            let wc = ce.wildcard_of();
            if !matches!(self.n3_cover(&wc, n3s), Ok(Some(_))) {
                return v_bogus(
                    EDE_NSEC_MISSING,
                    format!("no NSEC3 proves there is no wildcard at {ce}"),
                );
            }
            return v_secure();
        }
        let Ok(m) = self.n3_match(n, n3s) else {
            return v_bogus(EDE_BOGUS, "too many NSEC3 hashes");
        };
        if let Some(m) = m {
            if no_type(&m.types, n, zone, qtype) {
                return v_secure();
            }
            return v_bogus(
                EDE_BOGUS,
                format!("the NSEC3 record for {n} lists the type that was denied"),
            );
        }
        let Some((ce, _, cover)) = self.closest_encloser(n, zone, n3s) else {
            return v_bogus(
                EDE_NSEC_MISSING,
                format!("no NSEC3 proves {n} has no {} data", type_name(qtype)),
            );
        };
        let cover_flags = cover.flags;
        if qtype == TYPE_DS && (cover_flags & 1) != 0 {
            return v_insecure("opt-out");
        }
        let wc = ce.wildcard_of();
        if let Ok(Some(w)) = self.n3_match(&wc, n3s)
            && no_type(&w.types, &wc, zone, qtype)
        {
            return v_secure();
        }
        v_bogus(
            EDE_NSEC_MISSING,
            format!("no NSEC3 proves {n} has no {} data", type_name(qtype)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{TYPE_A, TYPE_AAAA, TYPE_MX, TYPE_NS, must_name};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    fn b64(s: &str) -> Vec<u8> {
        let cleaned: String = s.split_whitespace().collect();
        STANDARD.decode(cleaned).unwrap()
    }

    // Civil-from-days / YYYYMMDDHHMMSS UTC timestamp converter without external crates.
    fn stamp(s: &str) -> u32 {
        let y: i64 = s[0..4].parse().unwrap();
        let m: i64 = s[4..6].parse().unwrap();
        let d: i64 = s[6..8].parse().unwrap();
        let hh: i64 = s[8..10].parse().unwrap();
        let mm: i64 = s[10..12].parse().unwrap();
        let ss: i64 = s[12..14].parse().unwrap();
        // Howard Hinnant's days_from_civil algorithm
        let y_adj = y - if m <= 2 { 1 } else { 0 };
        let era = y_adj.div_euclid(400);
        let yoe = y_adj.rem_euclid(400);
        let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146097 + doe - 719468;
        (days * 86400 + hh * 3600 + mm * 60 + ss) as u32
    }

    fn key_rr(owner: &str, flags: u16, alg: u8, pub_b64: &str) -> Rr {
        let mut d = flags.to_be_bytes().to_vec();
        d.push(3);
        d.push(alg);
        d.extend_from_slice(&b64(pub_b64));
        Rr {
            name: must_name(owner),
            typ: TYPE_DNSKEY,
            class: 1,
            ttl: 3600,
            data: d,
            target: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sig_rr(
        owner: &str,
        covered: u16,
        alg: u8,
        labels: u8,
        ttl: u32,
        exp: &str,
        inc: &str,
        tag: u16,
        signer: &str,
        sig_b64: &str,
    ) -> Rr {
        let mut d = covered.to_be_bytes().to_vec();
        d.push(alg);
        d.push(labels);
        d.extend_from_slice(&ttl.to_be_bytes());
        d.extend_from_slice(&stamp(exp).to_be_bytes());
        d.extend_from_slice(&stamp(inc).to_be_bytes());
        d.extend_from_slice(&tag.to_be_bytes());
        d.extend_from_slice(must_name(signer).as_bytes());
        d.extend_from_slice(&b64(sig_b64));
        Rr {
            name: must_name(owner),
            typ: TYPE_RRSIG,
            class: 1,
            ttl,
            data: d,
            target: None,
        }
    }

    fn ds_of(tag: u16, alg: u8, dt: u8, digest_hex: &str) -> DsRec {
        let cleaned: String = digest_hex.split_whitespace().collect();
        let digest = data_encoding::HEXLOWER_PERMISSIVE
            .decode(cleaned.as_bytes())
            .unwrap();
        DsRec {
            tag,
            alg,
            dt,
            digest,
        }
    }

    struct Vector {
        name: &'static str,
        key: Rr,
        tag: u16,
        ds: Option<DsRec>,
        set: Vec<Rr>,
        sig: Rr,
        signer: &'static str,
        at: &'static str,
    }

    fn check_vector(v: &Vector) {
        let k = parse_key(&v.key).expect("parse_key");
        assert_eq!(k.tag, v.tag, "{}: key tag", v.name);
        if let Some(ds) = &v.ds {
            assert!(ds.matches(&v.key.name, &k), "{}: DS mismatch", v.name);
        }
        let now = stamp(v.at) as i64;
        let signer = must_name(v.signer);
        let vd = verify_set(
            &v.set,
            std::slice::from_ref(&v.sig),
            &signer,
            std::slice::from_ref(&k),
            now,
            &mut Budget::new(),
        );
        assert_eq!(vd.st, SecState::Secure, "{}: {:?}", v.name, vd);

        let mut tampered = v.set.clone();
        let last = tampered[0].data.len() - 1;
        tampered[0].data[last] ^= 1;
        let vd = verify_set(
            &tampered,
            std::slice::from_ref(&v.sig),
            &signer,
            std::slice::from_ref(&k),
            now,
            &mut Budget::new(),
        );
        assert_eq!(vd.st, SecState::Bogus, "{}: tampered accepted", v.name);

        let vd = verify_set(
            &v.set,
            std::slice::from_ref(&v.sig),
            &signer,
            std::slice::from_ref(&k),
            now + 20 * 365 * 24 * 3600,
            &mut Budget::new(),
        );
        assert_eq!(vd.st, SecState::Bogus);
        assert_eq!(vd.ede, EDE_SIG_EXPIRED, "{}: expired", v.name);

        let vd = verify_set(
            &v.set,
            &[],
            &signer,
            std::slice::from_ref(&k),
            now,
            &mut Budget::new(),
        );
        assert_eq!(vd.ede, EDE_RRSIGS_MISSING, "{}: missing", v.name);
    }

    #[test]
    fn test_signature_vectors() {
        let a_rr = |owner: &str, ip: [u8; 4]| -> Vec<Rr> {
            vec![Rr {
                name: must_name(owner),
                typ: TYPE_A,
                class: 1,
                ttl: 3600,
                data: ip.to_vec(),
                target: None,
            }]
        };
        let mx_rr = |pref: u8| -> Vec<Rr> {
            let mut data = vec![0, pref];
            data.extend_from_slice(must_name("mail.example.com").as_bytes());
            vec![Rr {
                name: must_name("example.com"),
                typ: TYPE_MX,
                class: 1,
                ttl: 3600,
                data,
                target: None,
            }]
        };
        let ns = [
            Rr {
                name: must_name("example"),
                typ: TYPE_NS,
                class: 1,
                ttl: 3600,
                data: must_name("ns1.example").as_bytes().to_vec(),
                target: None,
            },
            Rr {
                name: must_name("example"),
                typ: TYPE_NS,
                class: 1,
                ttl: 3600,
                data: must_name("ns2.example").as_bytes().to_vec(),
                target: None,
            },
        ];
        let txt_rr = |parts: &[&str]| -> Vec<Rr> {
            let mut d = Vec::new();
            for p in parts {
                d.push(p.len() as u8);
                d.extend_from_slice(p.as_bytes());
            }
            vec![Rr {
                name: must_name("www.example.org"),
                typ: 16,
                class: 1,
                ttl: 3600,
                data: d,
                target: None,
            }]
        };

        let vectors = vec![
            Vector {
                name: "RFC 6605 6.1 ECDSA P-256",
                key: key_rr(
                    "example.net",
                    257,
                    13,
                    "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
                ),
                tag: 55648,
                ds: Some(ds_of(
                    55648,
                    13,
                    2,
                    "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17",
                )),
                set: a_rr("www.example.net", [192, 0, 2, 1]),
                sig: sig_rr(
                    "www.example.net",
                    TYPE_A,
                    13,
                    3,
                    3600,
                    "20100909100439",
                    "20100812100439",
                    55648,
                    "example.net",
                    "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXA yGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==",
                ),
                signer: "example.net",
                at: "20100901000000",
            },
            Vector {
                name: "RFC 6605 6.2 ECDSA P-384",
                key: key_rr(
                    "example.net",
                    257,
                    14,
                    "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1 w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8 /uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40",
                ),
                tag: 10771,
                ds: Some(ds_of(
                    10771,
                    14,
                    4,
                    "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8 d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6",
                )),
                set: a_rr("www.example.net", [192, 0, 2, 1]),
                sig: sig_rr(
                    "www.example.net",
                    TYPE_A,
                    14,
                    3,
                    3600,
                    "20100909102025",
                    "20100812102025",
                    10771,
                    "example.net",
                    "/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP 95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuz WTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm",
                ),
                signer: "example.net",
                at: "20100901000000",
            },
            Vector {
                name: "RFC 8080 6.1 Ed25519, example 1",
                key: key_rr(
                    "example.com",
                    257,
                    15,
                    "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
                ),
                tag: 3613,
                ds: Some(ds_of(
                    3613,
                    15,
                    2,
                    "3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b",
                )),
                set: mx_rr(10),
                sig: sig_rr(
                    "example.com",
                    TYPE_MX,
                    15,
                    2,
                    3600,
                    "20150819220000",
                    "20150729220000",
                    3613,
                    "example.com",
                    "oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==",
                ),
                signer: "example.com",
                at: "20150801000000",
            },
            Vector {
                name: "RFC 8080 6.1 Ed25519, example 2",
                key: key_rr(
                    "example.com",
                    257,
                    15,
                    "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=",
                ),
                tag: 35217,
                ds: Some(ds_of(
                    35217,
                    15,
                    2,
                    "401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c6614c",
                )),
                set: mx_rr(10),
                sig: sig_rr(
                    "example.com",
                    TYPE_MX,
                    15,
                    2,
                    3600,
                    "20150819220000",
                    "20150729220000",
                    35217,
                    "example.com",
                    "zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg==",
                ),
                signer: "example.com",
                at: "20150801000000",
            },
            Vector {
                name: "RSASHA512 (dnspython test vector)",
                key: key_rr(
                    "example",
                    256,
                    10,
                    "AwEAAb2JvKjZ6l5qg2ab3qqUQhLGGjsiMIuQ 2zhaXJHdTntS+8LgUXo5yLFn7YF9YL1VX9V45ASGxUpz0u0chjWqBNtUO3Ymzas/vck9o21M 2Ce/LrpfYsqvJaLvGf/dozW9uSeMQq1mPKYGxo4uxyhZBhZewX8znXZySrAIozBPH3yp",
                ),
                tag: 5957,
                ds: None,
                set: vec![ns[1].clone(), ns[0].clone()],
                sig: sig_rr(
                    "example",
                    TYPE_NS,
                    10,
                    1,
                    3600,
                    "20200825161255",
                    "20200726161255",
                    5957,
                    "example",
                    "P9A+1zYke7yIiKEnxFMm+UIW2CIwy2WDvbx6g8hHiI8qISe6oeKveFW23OSk9+VwFgBiOpeM ygzzFbckY7RkGbOr4TR8ogDRANt6LhV402HuSXTV9hCLVFWU4PS+/fxxfOHCetsY5tWWSxZi zSHfgpGfsHWzQoAamag4XYDyykc=",
                ),
                signer: "example",
                at: "20200801000000",
            },
            Vector {
                name: "RSASHA256 (ldns)",
                key: key_rr(
                    "example.org",
                    257,
                    8,
                    "AwEAAbaUYSYPzkqAwdMHUCYnDiey+5/qIC1R+pUhsekSp0Eyrzj5zHlSxl8KKM7WHmh6xm3uJmfailKFhAPLYwZFE9admjBigMp+u7PrZX8tSy6reAzlLtwNHkDJZTT8whwP1Bmo1vIvAgAJ7oloRUjlOqpeHX/ehxwymbFFjaJT1q2+I1aKaZLAonRp0kGVft9KrjtaLXEgTieAqJI9f5JmqzAI3y7HeZEX0FlNooUrF4tuy4ZUUDVOBPfyv2TJmL8HNaZuHFvP6uMHdIeuizLTGD9slvbW3SJ1Ax8SBf79MlhqBjn9WpBWxj9MfkcPEIjWzECSAM7Ysvq6bp6yW3JiUeM=",
                ),
                tag: 30112,
                ds: None,
                set: txt_rr(&["Peyk", "rsa test"]),
                sig: sig_rr(
                    "www.example.org",
                    16,
                    8,
                    3,
                    3600,
                    "20300101000000",
                    "20200101000000",
                    30112,
                    "example.org",
                    "hQz4dkNYDHgKpv/MuW5fGUD+Zcmo8bvFh0MvhXhHXQuxnPRucsMen2+lWPYUWU+77rTGkSA62+p2caHfz3IKeG6Fk9NvoTD7QFsg7vpM0fDL4bnCYXTpCie4A7Ta/Oz9QamZ140NKXB6mjpaS4JXbdCBIkUA56Yj5I9zabEpfjwDI8lHlUtELcQMgW+6fEa7Y+qjZJsEWTO9CClMhkHEK8lkVBvW/4AgFOu0PO6BHvGp5JU+J6qsQkXW1nbGqYWIhA+9CluVwUYcFsGyj1eayN4eqjbslxH9wQakl3T3kEGziyttIOtjLZqE35lhx7KQru43AcURR4hpNKJrEJCgIg==",
                ),
                signer: "example.org",
                at: "20250101000000",
            },
        ];

        for v in &vectors {
            check_vector(v);
        }

        let v = &vectors[2];
        let mut k = parse_key(&v.key).unwrap();
        let now = stamp(v.at) as i64;
        let vd = verify_set(
            &v.set,
            std::slice::from_ref(&v.sig),
            &must_name("example.net"),
            std::slice::from_ref(&k),
            now,
            &mut Budget::new(),
        );
        assert_eq!(vd.st, SecState::Bogus, "accepted wrong signer");

        k.flags |= KEY_REVOKE;
        let vd = verify_set(
            &v.set,
            std::slice::from_ref(&v.sig),
            &must_name(v.signer),
            std::slice::from_ref(&k),
            now,
            &mut Budget::new(),
        );
        assert_eq!(vd.st, SecState::Bogus, "revoked key used");

        let mut k_valid = parse_key(&v.key).unwrap();
        k_valid.flags = KEY_ZONE | 1;
        let vd = verify_set(
            &v.set,
            std::slice::from_ref(&v.sig),
            &must_name(v.signer),
            &[k_valid],
            now,
            &mut Budget { sigs: 0, hashes: 0 },
        );
        assert_eq!(vd.st, SecState::Bogus, "budget ignored");
    }

    #[test]
    fn test_root_anchors() {
        let lines: Vec<String> = ROOT_ANCHORS.iter().map(|s| (*s).to_string()).collect();
        let a = parse_anchors(&lines).unwrap();
        let root_ds = &a[&DnsName::root()];
        assert_eq!(root_ds.len(), 2);
        assert_eq!(root_ds[0].tag, 20326);
        assert_eq!(root_ds[1].tag, 38696);

        assert!(parse_anchors(&["example. IN DNSKEY 257 3 8 AAAA".to_string()]).is_err());
        assert!(parse_anchors(&[". 3600 IN DS 1 8 2 abcd".to_string()]).is_err());
    }

    #[test]
    fn test_nsec3_hash() {
        let salt = data_encoding::HEXLOWER.decode(b"aabbccdd").unwrap();
        for (n, want) in [
            ("example", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"),
            ("a.example", "35mthgpgcu1qg68fab165klnsnk3dpvl"),
            ("*.w.example", "r53bq7cc2uvmubfu5ocmm6pers9tk9en"),
            ("x.y.w.example", "2vptu5timamqttgl4luu9kg21e0aor3s"),
        ] {
            let got = BASE32HEX_NOPAD
                .encode(&nsec3_hash(&must_name(n), &salt, 12))
                .to_ascii_lowercase();
            assert_eq!(got, want, "{n}");
        }
    }

    #[test]
    fn test_canonical_order() {
        let raw = |labels: &[&[u8]]| -> DnsName {
            let mut b = Vec::new();
            for l in labels {
                b.push(l.len() as u8);
                b.extend_from_slice(l);
            }
            b.push(0);
            DnsName::from_wire_bytes(b)
        };
        let names = [
            raw(&[b"example"]),
            raw(&[b"a", b"example"]),
            raw(&[b"yljkjljk", b"a", b"example"]),
            raw(&[b"z", b"a", b"example"]),
            raw(&[b"zabc", b"a", b"example"]),
            raw(&[b"z", b"example"]),
            raw(&[b"\x01", b"z", b"example"]),
            raw(&[b"*", b"z", b"example"]),
            raw(&[b"\x80", b"z", b"example"]),
        ];
        for i in 1..names.len() {
            assert!(
                names[i - 1].canon_cmp(&names[i]).is_lt(),
                "{:?} should sort before {:?}",
                names[i - 1],
                names[i]
            );
        }
    }

    #[test]
    fn test_nsec_covers() {
        let s = NsecRec {
            owner: must_name("b.example"),
            next: must_name("d.example"),
            types: Vec::new(),
        };
        for (n, want) in [
            ("c.example", true),
            ("x.b.example", true),
            ("b.example", false),
            ("d.example", false),
            ("e.example", false),
        ] {
            assert_eq!(s.covers(&must_name(n)), want, "{n}");
        }
        let last = NsecRec {
            owner: must_name("z.example"),
            next: must_name("example"),
            types: Vec::new(),
        };
        assert!(last.covers(&must_name("zz.example")));
        assert!(!last.covers(&must_name("a.example")));

        let types = [0, 7, 0x62, 0x01, 0, 0, 0, 0x03, 0x80];
        for ty in [
            TYPE_A,
            TYPE_NS,
            TYPE_SOA,
            TYPE_MX,
            TYPE_RRSIG,
            TYPE_NSEC,
            TYPE_DNSKEY,
        ] {
            assert!(type_bitmap(&types, ty), "type {ty} missing");
        }
        for ty in [TYPE_CNAME, TYPE_AAAA, TYPE_DS, 300] {
            assert!(!type_bitmap(&types, ty), "type {ty} present");
        }
    }

    #[test]
    fn test_dnssec_record_parser_robustness() {
        let seeds: Vec<Vec<u8>> = vec![
            vec![
                0, 1, 13, 2, 0, 0, 14, 16, 0x5f, 0, 0, 0, 0x5e, 0, 0, 0, 0xd9, 0x60, 7, b'e', b'x',
                b'a', b'm', b'p', b'l', b'e', 0, 1, 2, 3,
            ],
            vec![
                1, 0, 0, 0, 0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 0, 1, 0x40,
            ],
            vec![],
            vec![0xff; 64],
            vec![0; 128],
        ];
        let owner = must_name("abcdefghij0123456789abcdefghijkl.example");
        for d in seeds {
            for ty in [
                TYPE_RRSIG,
                TYPE_DNSKEY,
                TYPE_DS,
                TYPE_NSEC,
                TYPE_NSEC3,
                35,
                26,
            ] {
                let x = Rr {
                    name: owner.clone(),
                    typ: ty,
                    class: 1,
                    ttl: 60,
                    data: d.clone(),
                    target: None,
                };
                if let Some(s) = parse_sig(&x) {
                    let set = [Rr {
                        name: owner.clone(),
                        typ: s.covered,
                        class: 1,
                        ttl: 60,
                        data: d.clone(),
                        target: None,
                    }];
                    let _ = signed_data(&s, &set);
                }
                let _ = parse_key(&x);
                let _ = parse_ds(&x);
                if let Some(n) = parse_nsec(&x) {
                    let _ = n.covers(&owner);
                }
                if let Some(n) = parse_nsec3(&x) {
                    let _ = n.covers(&d);
                }
                let _ = canon_rdata(&x);
                let _ = type_bitmap(&d, 46);
            }
            for alg in [8u8, 10, 13, 14, 15] {
                assert!(!verify_algorithm(alg, &d, &d, &d));
            }
        }
    }
}
