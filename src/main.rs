use peyk::VERSION;
use peyk::config::{ROOT_HINTS, expand_listen_addr, parse_settings, usage_text};
use peyk::cookies::CookieManager;
use peyk::dnssec::{Validator, load_anchors};
use peyk::resolver::{Resolver, build_forward_table};
use peyk::server::{TlsState, run_healthcheck, serve_doh, serve_dot, serve_tcp, serve_udp};
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::net::{TcpListener, UdpSocket};
use tokio::signal::unix::{SignalKind, signal};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut st = match parse_settings(&args) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if st.show_help {
        println!("{}", usage_text());
        return ExitCode::SUCCESS;
    }
    if st.show_version {
        println!("peyk {VERSION}");
        return ExitCode::SUCCESS;
    }
    if !st.healthcheck.is_empty() {
        return match run_healthcheck(&st.healthcheck).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        };
    }

    if st.stale > Duration::from_secs(7 * 24 * 3600) {
        eprintln!("-stale must be between 0 and 7 days");
        return ExitCode::FAILURE;
    }

    let (fwd, fwd_to) = match build_forward_table(&st.forward) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    for f in &fwd {
        eprintln!("forwarding {} to {:?}", f.zone, f.addrs);
    }

    let dnssec = if st.dnssec == "validate" {
        let anchors = match load_anchors(&st.trust_anchor) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        };
        let ntas = st.ntas().unwrap_or_default();
        let mut zs: Vec<String> = anchors.keys().map(|z| z.to_string()).collect();
        zs.sort();
        eprintln!("DNSSEC validation on; trust anchors for {}", zs.join(" "));
        if !ntas.is_empty() {
            let ns: Vec<String> = ntas.iter().map(|n| n.to_string()).collect();
            eprintln!("not validating [{}] (negative trust anchors)", ns.join(" "));
        }
        Some(Arc::new(Validator::new(anchors, ntas)))
    } else {
        None
    };

    let mut use6 = false;
    if !st.only4
        && let Ok(sk) = UdpSocket::bind("[::]:0").await
        && sk.connect("[2001:500:2f::f]:53").await.is_ok()
    {
        use6 = true;
    }

    let lab = !st.roots.is_empty();
    let hint_strs: Vec<&str> = if lab {
        st.roots.iter().map(String::as_str).collect()
    } else {
        ROOT_HINTS.to_vec()
    };
    let mut roots = Vec::new();
    for h in hint_strs {
        let ip: IpAddr = match h.parse() {
            Ok(ip) => ip,
            Err(_) => {
                eprintln!("bad root address {h:?}");
                return ExitCode::FAILURE;
            }
        };
        if ip.is_ipv4() || use6 {
            roots.push(ip);
        }
    }
    if roots.is_empty() {
        eprintln!("no usable root servers");
        return ExitCode::FAILURE;
    }

    let allow = match st.acl() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let allow_len = allow.0.len();

    let cs_path = (!st.cookie_secret.is_empty()).then_some(st.cookie_secret.as_str());
    let cookies = match CookieManager::new(cs_path) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let tls = Arc::new(TlsState::new());
    if !st.dot.is_empty() || !st.doh.is_empty() {
        if let Err(e) = tls.load_certificate(&st.tls_cert, &st.tls_key) {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    }

    let r = Resolver::new(
        st.size,
        st.stale.as_secs() as i64,
        roots,
        st.port,
        use6,
        lab,
        fwd,
        fwd_to,
        allow,
        cookies,
        tls,
        dnssec,
        st.prefetch,
        st.qmin,
    );

    let r_rot = Arc::clone(&r);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        interval.tick().await;
        loop {
            interval.tick().await;
            r_rot.cookies.rotate_random_secret(SystemTime::now());
        }
    });

    let defaults = st.listen.is_empty();
    let listen_specs = if defaults {
        vec!["127.0.0.1:53".to_string(), "[::1]:53".to_string()]
    } else {
        st.listen.clone()
    };

    let mut bound = 0usize;
    for spec in &listen_specs {
        let (addrs, wildcard) = match expand_listen_addr(spec) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("listen {spec}: {e}");
                return ExitCode::FAILURE;
            }
        };
        let optional = wildcard || (defaults && spec == "[::1]:53");
        for addr in addrs {
            let udp = match UdpSocket::bind(addr).await {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    if optional {
                        eprintln!("skipping {addr}: {e}");
                        continue;
                    }
                    eprintln!("listen {addr}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let tcp = match TcpListener::bind(addr).await {
                Ok(l) => l,
                Err(e) => {
                    if optional {
                        eprintln!("skipping {addr}: {e}");
                        continue;
                    }
                    eprintln!("listen {addr}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            tokio::spawn(serve_udp(Arc::clone(&r), udp));
            tokio::spawn(serve_tcp(Arc::clone(&r), tcp));
            eprintln!("listening on {addr} (udp+tcp)");
            bound += 1;
        }
    }

    if !st.dot.is_empty() || !st.doh.is_empty() {
        let kx = if st.pq_only {
            "X25519MLKEM768 only"
        } else {
            "X25519MLKEM768 preferred"
        };
        for a in &st.dot {
            let addr: SocketAddr = match a.parse() {
                Ok(sa) => sa,
                Err(e) => {
                    eprintln!("-dot {a}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let l = match TcpListener::bind(addr).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("-dot {a}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            tokio::spawn(serve_dot(Arc::clone(&r), l, st.pq_only));
            eprintln!("DNS over TLS on {a} (TLS 1.3, {kx})");
            bound += 1;
        }
        for a in &st.doh {
            let addr: SocketAddr = match a.parse() {
                Ok(sa) => sa,
                Err(e) => {
                    eprintln!("-doh {a}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let l = match TcpListener::bind(addr).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("-doh {a}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            tokio::spawn(serve_doh(Arc::clone(&r), l, st.pq_only));
            eprintln!("DNS over HTTPS on https://{a}/dns-query (TLS 1.3, {kx})");
            bound += 1;
        }
    }

    if bound == 0 {
        eprintln!("could not listen on any address");
        return ExitCode::FAILURE;
    }

    eprintln!(
        "resolving from {} root addresses, IPv6 upstream: {}, QNAME minimisation: {}, {} client networks allowed",
        r.roots.len(),
        r.use6,
        r.qmin,
        allow_len
    );

    let mut sig_hup = signal(SignalKind::hangup()).expect("SIGHUP");
    let mut sig_usr1 = signal(SignalKind::user_defined1()).expect("SIGUSR1");
    let mut sig_usr2 = signal(SignalKind::user_defined2()).expect("SIGUSR2");
    let mut sig_int = signal(SignalKind::interrupt()).expect("SIGINT");
    let mut sig_term = signal(SignalKind::terminate()).expect("SIGTERM");

    loop {
        tokio::select! {
            _ = sig_hup.recv() => {
                st = r.reload(&st, &args);
            }
            _ = sig_usr2.recv() => {
                let n = r.flush_all();
                eprintln!("cache flushed ({n} record sets dropped)");
            }
            _ = sig_usr1.recv() => {
                eprintln!("{}", r.stats_line());
            }
            _ = sig_int.recv() => {
                eprintln!("interrupt, exiting");
                return ExitCode::SUCCESS;
            }
            _ = sig_term.recv() => {
                eprintln!("terminated, exiting");
                return ExitCode::SUCCESS;
            }
        }
    }
}
