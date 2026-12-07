use peyk::config::{Acl, IpPrefix, parse_args, parse_settings};
use peyk::cookies::CookieManager;
use peyk::dns::{
    Packer, RC_NOERROR, RC_NXDOMAIN, RC_REFUSED, RC_SERVFAIL, Rr, TYPE_A, TYPE_CNAME, TYPE_NS,
    TYPE_SOA, build_query, must_name, parse_msg,
};
use peyk::resolver::{Resolver, build_forward_table};
use peyk::server::{TlsState, run_healthcheck, serve_tcp, serve_udp};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

fn make_reply(
    req: &[u8],
    rcode: u16,
    aa: bool,
    an: &[Rr],
    ns: &[Rr],
    ar: &[Rr],
    preserve_qcase: bool,
) -> Vec<u8> {
    let m = parse_msg(req).unwrap();
    let qend = 12 + m.qraw.len() + 4;
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&req[..2]);
    buf.extend_from_slice(&[0u8; 10]);
    if preserve_qcase {
        buf.extend_from_slice(&req[12..qend]);
    } else {
        buf.extend_from_slice(m.qname.as_bytes());
        buf.extend_from_slice(&req[12 + m.qraw.len()..qend]);
    }
    let mut packer = Packer::new(buf, HashMap::new());
    for r in an {
        packer.pack_rr(r);
    }
    for r in ns {
        packer.pack_rr(r);
    }
    for r in ar {
        packer.pack_rr(r);
    }
    let mut f = 0x8000 | (rcode & 0xF);
    if aa {
        f |= 0x0400;
    }
    packer.buf[2..4].copy_from_slice(&f.to_be_bytes());
    packer.buf[4..6].copy_from_slice(&1u16.to_be_bytes());
    packer.buf[6..8].copy_from_slice(&(an.len() as u16).to_be_bytes());
    packer.buf[8..10].copy_from_slice(&(ns.len() as u16).to_be_bytes());
    packer.buf[10..12].copy_from_slice(&(ar.len() as u16).to_be_bytes());
    packer.buf
}

fn soa_rdata(mname: &str, rname: &str, min_ttl: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(must_name(mname).as_bytes());
    out.extend_from_slice(must_name(rname).as_bytes());
    out.extend_from_slice(&1u32.to_be_bytes()); // serial
    out.extend_from_slice(&3600u32.to_be_bytes());
    out.extend_from_slice(&900u32.to_be_bytes());
    out.extend_from_slice(&604800u32.to_be_bytes());
    out.extend_from_slice(&min_ttl.to_be_bytes());
    out
}

#[test]
fn test_config_parsing_and_precedence() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let cfg_path =
        std::env::temp_dir().join(format!("peyk-cfg-{}-{nanos}.conf", std::process::id()));
    fs::write(
        &cfg_path,
        "# comment\nlisten 127.0.0.1:5353\nallow 10.0.0.0/8\ncache 5000\nprefetch false\nqname-minimisation true\nstale 2h30m\n",
    )
    .unwrap();

    let args = vec![
        "-config".to_string(),
        cfg_path.to_str().unwrap().to_string(),
        "-allow".to_string(),
        "192.168.0.0/16".to_string(),
        "-cache".to_string(),
        "10000".to_string(),
    ];
    let st = parse_settings(&args).unwrap();
    assert_eq!(st.listen, vec!["127.0.0.1:5353"]);
    assert_eq!(st.allowed, vec!["10.0.0.0/8", "192.168.0.0/16"]);
    assert_eq!(st.size, 10000);
    assert!(!st.prefetch);
    assert!(st.qmin);
    assert_eq!(st.stale, Duration::from_secs(2 * 3600 + 30 * 60));

    let _ = fs::remove_file(&cfg_path);

    assert!(parse_args(&["-cache".into(), "50".into()]).is_err());
    assert!(parse_args(&["-dot".into(), "127.0.0.1:853".into()]).is_err());
    assert!(parse_args(&["-dnssec".into(), "bogus".into()]).is_err());
}

#[tokio::test]
async fn test_iterative_resolution_cache_bailiwick_stale_and_clients() {
    // Single mock authoritative UDP server on 127.0.0.1:<port> acting as root + TLD + leaf.
    let auth_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let auth_port = auth_sock.local_addr().unwrap().port();
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let freeze_auth = Arc::new(AtomicBool::new(false));

    let auth_calls_srv = Arc::clone(&auth_calls);
    let freeze_srv = Arc::clone(&freeze_auth);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, from)) = auth_sock.recv_from(&mut buf).await else {
                break;
            };
            if freeze_srv.load(Ordering::Relaxed) {
                continue;
            }
            auth_calls_srv.fetch_add(1, Ordering::Relaxed);
            let req = &buf[..n];
            let m = parse_msg(req).unwrap();
            let qn = m.qname.to_string();

            let reply = if qn == "com." && m.qtype == TYPE_A {
                // Referral from root to com.
                make_reply(
                    req,
                    RC_NOERROR,
                    false,
                    &[],
                    &[Rr {
                        name: must_name("com"),
                        typ: TYPE_NS,
                        class: 1,
                        ttl: 300,
                        data: must_name("a.nic.com").as_bytes().to_vec(),
                        target: Some(must_name("a.nic.com")),
                    }],
                    &[Rr {
                        name: must_name("a.nic.com"),
                        typ: TYPE_A,
                        class: 1,
                        ttl: 300,
                        data: vec![127, 0, 0, 1],
                        target: None,
                    }],
                    true,
                )
            } else if qn == "example.com." && m.qtype == TYPE_A {
                // Referral from com to example.com.
                make_reply(
                    req,
                    RC_NOERROR,
                    false,
                    &[],
                    &[Rr {
                        name: must_name("example.com"),
                        typ: TYPE_NS,
                        class: 1,
                        ttl: 300,
                        data: must_name("ns1.example.com").as_bytes().to_vec(),
                        target: Some(must_name("ns1.example.com")),
                    }],
                    &[Rr {
                        name: must_name("ns1.example.com"),
                        typ: TYPE_A,
                        class: 1,
                        ttl: 300,
                        data: vec![127, 0, 0, 1],
                        target: None,
                    }],
                    true,
                )
            } else if qn == "www.example.com." && m.qtype == TYPE_A {
                make_reply(
                    req,
                    RC_NOERROR,
                    true,
                    &[Rr {
                        name: must_name("www.example.com"),
                        typ: TYPE_A,
                        class: 1,
                        ttl: 60,
                        data: vec![192, 0, 2, 10],
                        target: None,
                    }],
                    &[],
                    &[],
                    true,
                )
            } else if qn == "alias.example.com." && m.qtype == TYPE_A {
                make_reply(
                    req,
                    RC_NOERROR,
                    true,
                    &[
                        Rr {
                            name: must_name("alias.example.com"),
                            typ: TYPE_CNAME,
                            class: 1,
                            ttl: 60,
                            data: must_name("www.example.com").as_bytes().to_vec(),
                            target: Some(must_name("www.example.com")),
                        },
                        Rr {
                            name: must_name("www.example.com"),
                            typ: TYPE_A,
                            class: 1,
                            ttl: 60,
                            data: vec![192, 0, 2, 10],
                            target: None,
                        },
                    ],
                    &[],
                    &[],
                    true,
                )
            } else if qn == "evil.com." && m.qtype == TYPE_A {
                make_reply(
                    req,
                    RC_NOERROR,
                    false,
                    &[],
                    &[Rr {
                        name: must_name("evil.com"),
                        typ: TYPE_NS,
                        class: 1,
                        ttl: 300,
                        data: must_name("ns.evil.com").as_bytes().to_vec(),
                        target: Some(must_name("ns.evil.com")),
                    }],
                    &[Rr {
                        name: must_name("ns.evil.com"),
                        typ: TYPE_A,
                        class: 1,
                        ttl: 300,
                        data: vec![127, 0, 0, 1],
                        target: None,
                    }],
                    true,
                )
            } else if qn == "poison.evil.com." && m.qtype == TYPE_A {
                // Out-of-zone A record for www.example.com stuffed into evil.com's answer!
                make_reply(
                    req,
                    RC_NOERROR,
                    true,
                    &[
                        Rr {
                            name: must_name("poison.evil.com"),
                            typ: TYPE_A,
                            class: 1,
                            ttl: 60,
                            data: vec![6, 6, 6, 1],
                            target: None,
                        },
                        Rr {
                            name: must_name("www.example.com"),
                            typ: TYPE_A,
                            class: 1,
                            ttl: 60,
                            data: vec![6, 6, 6, 6],
                            target: None,
                        },
                    ],
                    &[],
                    &[],
                    true,
                )
            } else if qn == "nocase.example.com." && m.qtype == TYPE_A {
                // Deliberately ignore 0x20 case in question.
                make_reply(
                    req,
                    RC_NOERROR,
                    true,
                    &[Rr {
                        name: must_name("nocase.example.com"),
                        typ: TYPE_A,
                        class: 1,
                        ttl: 60,
                        data: vec![192, 0, 2, 99],
                        target: None,
                    }],
                    &[],
                    &[],
                    false,
                )
            } else if qn == "short.example.com." && m.qtype == TYPE_A {
                make_reply(
                    req,
                    RC_NOERROR,
                    true,
                    &[Rr {
                        name: must_name("short.example.com"),
                        typ: TYPE_A,
                        class: 1,
                        ttl: 1,
                        data: vec![192, 0, 2, 97],
                        target: None,
                    }],
                    &[],
                    &[],
                    true,
                )
            } else {
                make_reply(
                    req,
                    RC_NXDOMAIN,
                    true,
                    &[],
                    &[Rr {
                        name: must_name("example.com"),
                        typ: TYPE_SOA,
                        class: 1,
                        ttl: 60,
                        data: soa_rdata("ns1.example.com", "host.example.com", 60),
                        target: None,
                    }],
                    &[],
                    true,
                )
            };
            let _ = auth_sock.send_to(&reply, from).await;
        }
    });

    // Forward zone mock server on a distinct loopback IP (127.0.0.10)
    let fwd_sock = UdpSocket::bind("127.0.0.10:0").await.unwrap();
    let fwd_port = fwd_sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, from)) = fwd_sock.recv_from(&mut buf).await else {
                break;
            };
            let req = &buf[..n];
            let m = parse_msg(req).unwrap();
            let reply = if m.qname == must_name("db.corp.internal") && m.qtype == TYPE_A {
                make_reply(
                    req,
                    RC_NOERROR,
                    true,
                    &[Rr {
                        name: must_name("db.corp.internal"),
                        typ: TYPE_A,
                        class: 1,
                        ttl: 60,
                        data: vec![10, 1, 2, 3],
                        target: None,
                    }],
                    &[],
                    &[],
                    true,
                )
            } else {
                make_reply(req, RC_NXDOMAIN, true, &[], &[], &[], true)
            };
            let _ = fwd_sock.send_to(&reply, from).await;
        }
    });

    let (fwd, fwd_to) =
        build_forward_table(&[format!("corp.internal=127.0.0.10:{fwd_port}")]).unwrap();
    let r = Resolver::new(
        10_000,
        3600,
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        auth_port,
        false,
        true,
        fwd,
        fwd_to,
        Acl(vec![IpPrefix::parse("127.0.0.1/32").unwrap()]),
        Arc::new(CookieManager::new(None).unwrap()),
        Arc::new(TlsState::new()),
        None,
        true,
        true,
    );

    // Start UDP & TCP client listeners
    let udp_srv = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_addr = udp_srv.local_addr().unwrap();
    let tcp_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_srv.local_addr().unwrap();
    tokio::spawn(serve_udp(Arc::clone(&r), udp_srv));
    tokio::spawn(serve_tcp(Arc::clone(&r), tcp_srv));

    async fn ask_udp(udp_addr: SocketAddr, name: &str, qtype: u16, rd: bool) -> peyk::dns::Message {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(udp_addr).await.unwrap();
        let (mut q, _, _) = build_query(&must_name(name), qtype, true, &[], false);
        if rd {
            q[2] |= 0x01;
        }
        sock.send(&q).await.unwrap();
        let mut buf = [0u8; 4096];
        let n = timeout(Duration::from_secs(5), sock.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        parse_msg(&buf[..n]).unwrap()
    }

    // 1. Iterative resolution + cache hit
    let m1 = ask_udp(udp_addr, "www.example.com", TYPE_A, true).await;
    assert_eq!(m1.rcode(), RC_NOERROR);
    assert_eq!(m1.an[0].data, vec![192, 0, 2, 10]);
    let calls_after_cold = auth_calls.load(Ordering::Relaxed);
    assert!(calls_after_cold >= 3);

    let m2 = ask_udp(udp_addr, "www.example.com", TYPE_A, true).await;
    assert_eq!(m2.an[0].data, vec![192, 0, 2, 10]);
    assert_eq!(auth_calls.load(Ordering::Relaxed), calls_after_cold);

    // 2. CNAME following
    let mc = ask_udp(udp_addr, "alias.example.com", TYPE_A, true).await;
    assert_eq!(mc.an.len(), 2);
    assert_eq!(mc.an[0].typ, TYPE_CNAME);
    assert_eq!(mc.an[1].typ, TYPE_A);
    assert_eq!(mc.an[1].data, vec![192, 0, 2, 10]);

    // 3. Bailiwick protection: poison.evil.com cannot poison www.example.com
    let mp = ask_udp(udp_addr, "poison.evil.com", TYPE_A, true).await;
    assert_eq!(mp.an.len(), 1);
    assert_eq!(mp.an[0].data, vec![6, 6, 6, 1]);
    let mw = ask_udp(udp_addr, "www.example.com", TYPE_A, true).await;
    assert_eq!(mw.an[0].data, vec![192, 0, 2, 10]);

    // 4. 0x20 wrong case rejected -> SERVFAIL
    let m0x20 = ask_udp(
        udp_addr,
        "abcdefghijklmnopqrstuvwxyz.nocase.example.com",
        TYPE_A,
        true,
    )
    .await;
    assert_eq!(m0x20.rcode(), RC_SERVFAIL);

    // 5. Local answers & refusals
    let m_local = ask_udp(udp_addr, "localhost", TYPE_A, true).await;
    assert_eq!(m_local.an[0].data, vec![127, 0, 0, 1]);

    let m_onion = ask_udp(udp_addr, "secret.onion", TYPE_A, true).await;
    assert_eq!(m_onion.rcode(), RC_NXDOMAIN);

    let m_refused = ask_udp(udp_addr, "www.example.com", TYPE_A, false).await;
    assert_eq!(m_refused.rcode(), RC_REFUSED);

    // 6. Forward zone
    let m_fwd = ask_udp(udp_addr, "db.corp.internal", TYPE_A, true).await;
    assert_eq!(m_fwd.rcode(), RC_NOERROR);
    assert_eq!(m_fwd.an[0].data, vec![10, 1, 2, 3]);

    // 7. Serve-stale when authority freezes after TTL=1 expires
    let ms1 = ask_udp(udp_addr, "short.example.com", TYPE_A, true).await;
    assert_eq!(ms1.an[0].data, vec![192, 0, 2, 97]);
    freeze_auth.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let ms2 = ask_udp(udp_addr, "short.example.com", TYPE_A, true).await;
    assert_eq!(ms2.rcode(), RC_NOERROR);
    assert_eq!(ms2.an[0].data, vec![192, 0, 2, 97]);
    assert_eq!(ms2.an[0].ttl, 30);

    // 8. TCP client serving
    let mut tcp = TcpStream::connect(tcp_addr).await.unwrap();
    let (mut q, _, _) = build_query(&must_name("www.example.com"), TYPE_A, true, &[], false);
    q[2] |= 0x01;
    tcp.write_all(&(q.len() as u16).to_be_bytes())
        .await
        .unwrap();
    tcp.write_all(&q).await.unwrap();
    let mut lb = [0u8; 2];
    tcp.read_exact(&mut lb).await.unwrap();
    let mut tbody = vec![0u8; u16::from_be_bytes(lb) as usize];
    tcp.read_exact(&mut tbody).await.unwrap();
    let mtcp = parse_msg(&tbody).unwrap();
    assert_eq!(mtcp.an[0].data, vec![192, 0, 2, 10]);

    // 9. Healthcheck helper
    run_healthcheck(&udp_addr.to_string())
        .await
        .expect("healthcheck should pass");

    // 10. Disallowed client IP gets silence
    let disallowed_sock = UdpSocket::bind("127.0.0.50:0").await.unwrap();
    disallowed_sock.connect(udp_addr).await.unwrap();
    disallowed_sock.send(&q).await.unwrap();
    let mut drop_buf = [0u8; 512];
    assert!(
        timeout(
            Duration::from_millis(400),
            disallowed_sock.recv(&mut drop_buf)
        )
        .await
        .is_err()
    );
}
