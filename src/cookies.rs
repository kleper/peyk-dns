use crate::unmap_ip;
use arc_swap::ArcSwap;
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::fs;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// SipHash-2-4 with a 128-bit key, per RFC 9018.
pub fn siphash24(key: &[u8; 16], msg: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..].try_into().unwrap());
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    macro_rules! sip_round {
        () => {
            v0 = v0.wrapping_add(v1);
            v1 = v1.rotate_left(13);
            v1 ^= v0;
            v0 = v0.rotate_left(32);
            v2 = v2.wrapping_add(v3);
            v3 = v3.rotate_left(16);
            v3 ^= v2;
            v0 = v0.wrapping_add(v3);
            v3 = v3.rotate_left(21);
            v3 ^= v0;
            v2 = v2.wrapping_add(v1);
            v1 = v1.rotate_left(17);
            v1 ^= v2;
            v2 = v2.rotate_left(32);
        };
    }

    let n = msg.len();
    let mut rest = msg;
    while rest.len() >= 8 {
        let m = u64::from_le_bytes(rest[..8].try_into().unwrap());
        v3 ^= m;
        sip_round!();
        sip_round!();
        v0 ^= m;
        rest = &rest[8..];
    }
    let mut last = [0u8; 8];
    last[..rest.len()].copy_from_slice(rest);
    last[7] = n as u8;
    let m = u64::from_le_bytes(last);
    v3 ^= m;
    sip_round!();
    sip_round!();
    v0 ^= m;
    v2 ^= 0xff;
    sip_round!();
    sip_round!();
    sip_round!();
    sip_round!();
    v0 ^ v1 ^ v2 ^ v3
}

#[derive(Clone, Debug)]
pub struct CookieSecrets {
    pub cur: [u8; 16],
    pub prev: [u8; 16],
    pub has_prev: bool,
    pub random: bool,
    pub born: SystemTime,
}

pub struct CookieManager {
    secrets: ArcSwap<CookieSecrets>,
    client_secret: [u8; 32],
}

impl CookieManager {
    pub fn new(path: Option<&str>) -> Result<Self, String> {
        let mut cs = [0u8; 32];
        let rng = SystemRandom::new();
        let _ = rng.fill(&mut cs);
        let initial = load_cookie_secret(path)?;
        Ok(Self {
            secrets: ArcSwap::from_pointee(initial),
            client_secret: cs,
        })
    }

    pub fn install_secret(&self, mut s: CookieSecrets) {
        let old = self.secrets.load();
        if old.cur != s.cur {
            s.prev = old.cur;
            s.has_prev = true;
        } else {
            s.prev = old.prev;
            s.has_prev = old.has_prev;
        }
        self.secrets.store(Arc::new(s));
    }

    pub fn rotate_random_secret(&self, now: SystemTime) {
        let s = self.secrets.load();
        if s.random
            && now
                .duration_since(s.born)
                .is_ok_and(|d| d >= Duration::from_secs(24 * 3600))
        {
            let mut cur = [0u8; 16];
            let _ = SystemRandom::new().fill(&mut cur);
            self.install_secret(CookieSecrets {
                cur,
                prev: [0u8; 16],
                has_prev: false,
                random: true,
                born: now,
            });
        }
    }

    /// Checks whether `sc` is a server cookie issued to `client` under either active secret.
    /// Returns `(ok, fresh)`.
    pub fn check_server_cookie(
        &self,
        cc: &[u8],
        sc: &[u8],
        client: IpAddr,
        now: SystemTime,
    ) -> (bool, bool) {
        if sc.len() != 16 || sc[0] != 1 {
            return (false, false);
        }
        let ts = u32::from_be_bytes([sc[4], sc[5], sc[6], sc[7]]);
        let now_secs = now
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        // Serial arithmetic (RFC 1982).
        let age = now_secs.wrapping_sub(ts) as i32;
        if !(-300..=3600).contains(&age) {
            return (false, false);
        }
        let s = self.secrets.load();
        let keys: [Option<&[u8; 16]>; 2] = [Some(&s.cur), s.has_prev.then_some(&s.prev)];
        for (i, k) in keys.into_iter().enumerate() {
            let Some(key) = k else { continue };
            let want = cookie_hash(key, cc, &sc[..8], client);
            if verify_slices_are_equal(&want[8..], &sc[8..]).is_ok() {
                return (true, age < 1800 && i == 0);
            }
        }
        (false, false)
    }

    pub fn new_server_cookie(&self, cc: &[u8], client: IpAddr, now: SystemTime) -> Vec<u8> {
        let s = self.secrets.load();
        let ts = now
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        server_cookie(&s.cur, cc, ts, client)
    }

    /// Per-server client cookie (RFC 7873 Section 4.1).
    pub fn client_cookie(&self, server: IpAddr) -> [u8; 8] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.client_secret);
        let ip = unmap_ip(server);
        let tag = match ip {
            IpAddr::V4(v4) => hmac::sign(&key, &v4.octets()),
            IpAddr::V6(v6) => hmac::sign(&key, &v6.octets()),
        };
        tag.as_ref()[..8].try_into().unwrap()
    }
}

pub fn load_cookie_secret(path: Option<&str>) -> Result<CookieSecrets, String> {
    let born = SystemTime::now();
    let Some(p) = path.filter(|s| !s.is_empty()) else {
        let mut cur = [0u8; 16];
        let _ = SystemRandom::new().fill(&mut cur);
        return Ok(CookieSecrets {
            cur,
            prev: [0u8; 16],
            has_prev: false,
            random: true,
            born,
        });
    };
    let data = fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?;
    let bytes = data_encoding::HEXLOWER_PERMISSIVE
        .decode(data.trim().as_bytes())
        .map_err(|_| {
            format!("{p}: the cookie secret must be 32 hex digits (try: openssl rand -hex 16)")
        })?;
    if bytes.len() != 16 {
        return Err(format!(
            "{p}: the cookie secret must be 32 hex digits (try: openssl rand -hex 16)"
        ));
    }
    let mut cur = [0u8; 16];
    cur.copy_from_slice(&bytes);
    Ok(CookieSecrets {
        cur,
        prev: [0u8; 16],
        has_prev: false,
        random: false,
        born,
    })
}

pub fn server_cookie(secret: &[u8; 16], cc: &[u8], ts: u32, client: IpAddr) -> Vec<u8> {
    let mut head = [1u8, 0, 0, 0, 0, 0, 0, 0];
    head[4..8].copy_from_slice(&ts.to_be_bytes());
    cookie_hash(secret, cc, &head, client)
}

pub fn cookie_hash(secret: &[u8; 16], cc: &[u8], head: &[u8], client: IpAddr) -> Vec<u8> {
    let mut input = Vec::with_capacity(32);
    input.extend_from_slice(cc);
    input.extend_from_slice(head);
    match unmap_ip(client) {
        IpAddr::V4(v4) => input.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => input.extend_from_slice(&v6.octets()),
    }
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(head);
    out.extend_from_slice(&siphash24(secret, &input).to_le_bytes());
    out
}

pub fn split_cookie(c: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    if c.len() < 8 || (c.len() > 8 && c.len() < 16) || c.len() > 40 {
        return Err("malformed DNS cookie");
    }
    Ok((&c[..8], &c[8..]))
}

pub fn same_client_cookie(reply: &[u8], ours: &[u8]) -> bool {
    reply.len() >= 8 && &reply[..8] == ours
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        data_encoding::HEXLOWER_PERMISSIVE
            .decode(s.as_bytes())
            .unwrap()
    }

    fn hex_lower(b: &[u8]) -> String {
        data_encoding::HEXLOWER.encode(b)
    }

    #[test]
    fn test_siphash() {
        let mut k = [0u8; 16];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        let msg: Vec<u8> = (0u8..15).collect();
        assert_eq!(siphash24(&k, &msg), 0xa129ca6149be45e5);
    }

    #[test]
    fn test_server_cookie_vectors() {
        let sec: [u8; 16] = unhex("e5e973e5a6b2a43f48e7dc849e37bfcf")
            .try_into()
            .unwrap();
        let ip: IpAddr = "198.51.100.100".parse().unwrap();
        let cc = unhex("2464c4abcf10c957");
        assert_eq!(
            hex_lower(&server_cookie(&sec, &cc, 1559731985, ip)),
            "010000005cf79f111f8130c3eee29480"
        );
        assert_eq!(
            hex_lower(&server_cookie(&sec, &cc, 1559734385, ip)),
            "010000005cf7a871d4a564a1442aca77"
        );

        let mgr = CookieManager::new(None).unwrap();
        mgr.secrets.store(Arc::new(CookieSecrets {
            cur: sec,
            prev: [0u8; 16],
            has_prev: false,
            random: false,
            born: UNIX_EPOCH,
        }));

        // RFC 9018 Appendix A.3: non-zero reserved bytes, checked 40m after issuance.
        let inp = unhex("fc93fc62807ddb8601abcdef5cf78f71a314227b6679ebf5");
        let v4_a3: IpAddr = "203.0.113.203".parse().unwrap();
        let (ok, fresh) = mgr.check_server_cookie(
            &inp[..8],
            &inp[8..],
            v4_a3,
            UNIX_EPOCH + Duration::from_secs(1559727985 + 2400),
        );
        assert!(ok && !fresh, "A.3: want valid but due for renewal");
        assert_eq!(
            hex_lower(&server_cookie(&sec, &inp[..8], 1559734700, v4_a3)),
            "010000005cf7a9acf73a7810aca2381e"
        );

        // RFC 9018 Appendix A.4: IPv6, secret rolled over; old secret verifies.
        let old: [u8; 16] = unhex("dd3bdf9344b678b185a6f5cb60fca715")
            .try_into()
            .unwrap();
        let nw: [u8; 16] = unhex("445536bcd2513298075a5d379663c962")
            .try_into()
            .unwrap();
        mgr.secrets.store(Arc::new(CookieSecrets {
            cur: nw,
            prev: old,
            has_prev: true,
            random: false,
            born: UNIX_EPOCH,
        }));
        let v6: IpAddr = "2001:db8:220:1:59de:d0f4:8769:82b8".parse().unwrap();
        let inp4 = unhex("22681ab97d52c298010000005cf7c57926556bd0934c72f8");
        let at4 = UNIX_EPOCH + Duration::from_secs(1559741961);
        let (ok, fresh) = mgr.check_server_cookie(&inp4[..8], &inp4[8..], v6, at4);
        assert!(ok && !fresh);
        assert_eq!(
            hex_lower(&mgr.new_server_cookie(&inp4[..8], v6, at4)),
            "010000005cf7c609a6bb79d16625507a"
        );

        let sc = mgr.new_server_cookie(&inp4[..8], v6, at4);
        let mut tampered = sc.clone();
        tampered[15] ^= 1;
        let other_v6: IpAddr = "2001:db8::1".parse().unwrap();
        for (name, t, ip, cookie) in [
            (
                "61 minutes old",
                at4 + Duration::from_secs(61 * 60),
                v6,
                &sc,
            ),
            (
                "6 minutes ahead",
                at4 - Duration::from_secs(6 * 60),
                v6,
                &sc,
            ),
            ("other client", at4, other_v6, &sc),
            ("tampered", at4, v6, &tampered),
        ] {
            let (ok, _) = mgr.check_server_cookie(&inp4[..8], cookie, ip, t);
            assert!(!ok, "{name}: should be rejected");
        }
        let (ok, fresh) =
            mgr.check_server_cookie(&inp4[..8], &sc, v6, at4 + Duration::from_secs(10 * 60));
        assert!(ok && fresh);
    }

    #[test]
    fn test_split_cookie() {
        for (n, want) in [
            (0, false),
            (7, false),
            (8, true),
            (9, false),
            (15, false),
            (16, true),
            (24, true),
            (40, true),
            (41, false),
        ] {
            assert_eq!(split_cookie(&vec![0u8; n]).is_ok(), want, "len {n}");
        }
    }
}
