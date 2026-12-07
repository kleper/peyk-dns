use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use peyk::config::{Acl, IpPrefix};
use peyk::cookies::CookieManager;
use peyk::dns::{TYPE_A, build_query, must_name, parse_msg};
use peyk::resolver::Resolver;
use peyk::server::{TlsState, serve_doh, serve_dot};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use rustls::crypto::aws_lc_rs as provider;
use rustls::{ClientConfig, NamedGroup, RootCertStore};
use rustls_pki_types::{CertificateDer, ServerName};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("peyk-test-{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_cert(tls: &TlsState, name: &str) -> RootCertStore {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "peyk test");
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let kp = KeyPair::generate().unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let dir = temp_dir(name);
    let cert_path = dir.join("c.pem");
    let key_path = dir.join("k.pem");
    fs::write(&cert_path, cert.pem()).unwrap();
    fs::write(&key_path, kp.serialize_pem()).unwrap();
    tls.load_certificate(cert_path.to_str().unwrap(), key_path.to_str().unwrap())
        .unwrap();

    let mut store = RootCertStore::empty();
    store
        .add(CertificateDer::from(cert.der().to_vec()))
        .unwrap();
    let _ = fs::remove_dir_all(&dir);
    store
}

fn test_resolver(allow_cidr: &str) -> Arc<Resolver> {
    let acl = Acl(vec![IpPrefix::parse(allow_cidr).unwrap()]);
    let cookies = Arc::new(CookieManager::new(None).unwrap());
    let tls = Arc::new(TlsState::new());
    Resolver::new(
        1000,
        0,
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        53,
        false,
        true,
        Vec::new(),
        HashMap::new(),
        acl,
        cookies,
        tls,
        None,
        true,
        true,
    )
}

fn localhost_query() -> Vec<u8> {
    let (mut q, _, _) = build_query(&must_name("localhost"), TYPE_A, false, &[], false);
    q[0] = 0;
    q[1] = 0;
    q[2] |= 0x01;
    q
}

fn assert_answers_localhost(resp: &[u8]) {
    let m = parse_msg(resp).expect("valid dns message");
    assert_eq!(m.an.len(), 1, "expected 1 answer, got {:?}", m.an);
    assert_eq!(m.an[0].data, vec![127, 0, 0, 1]);
}

#[tokio::test]
async fn test_dot_post_quantum() {
    let r = test_resolver("127.0.0.0/8");
    let roots = test_cert(&r.tls, "dot");

    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(serve_dot(Arc::clone(&r), l, false));

    let ask = |groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
               max_tls12: bool| {
        let roots = roots.clone();
        async move {
            let mut prov = provider::default_provider();
            if let Some(g) = groups {
                prov.kx_groups = g;
            }
            let versions: Vec<&'static rustls::SupportedProtocolVersion> = if max_tls12 {
                vec![&rustls::version::TLS12]
            } else {
                vec![&rustls::version::TLS13]
            };
            let mut cfg = ClientConfig::builder_with_provider(Arc::new(prov))
                .with_protocol_versions(&versions)
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"dot".to_vec()];
            let connector = TlsConnector::from(Arc::new(cfg));
            let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
            let sn = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
            let mut tls_stream = connector
                .connect(sn, tcp)
                .await
                .map_err(|e| e.to_string())?;
            let q = localhost_query();
            let mut out = (q.len() as u16).to_be_bytes().to_vec();
            out.extend_from_slice(&q);
            tls_stream
                .write_all(&out)
                .await
                .map_err(|e| e.to_string())?;
            let mut lb = [0u8; 2];
            tls_stream
                .read_exact(&mut lb)
                .await
                .map_err(|e| e.to_string())?;
            let mut resp = vec![0u8; u16::from_be_bytes(lb) as usize];
            tls_stream
                .read_exact(&mut resp)
                .await
                .map_err(|e| e.to_string())?;
            assert_answers_localhost(&resp);
            let kx = tls_stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name();
            Ok::<NamedGroup, String>(kx)
        }
    };

    let g = ask(None, false).await.expect("default PQ client");
    assert_eq!(g, NamedGroup::X25519MLKEM768);

    let g = ask(Some(vec![provider::kx_group::X25519]), false)
        .await
        .expect("classical X25519 client should still work");
    assert_eq!(g, NamedGroup::X25519);

    assert!(ask(None, true).await.is_err(), "TLS 1.2 accepted");

    // -pq-only refuses classical-only clients.
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = l2.local_addr().unwrap();
    tokio::spawn(serve_dot(Arc::clone(&r), l2, true));

    let mut prov_classic = provider::default_provider();
    prov_classic.kx_groups = vec![provider::kx_group::X25519];
    let cfg_classic = ClientConfig::builder_with_provider(Arc::new(prov_classic))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr2).await.unwrap();
    let sn = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    let classic_res = TlsConnector::from(Arc::new(cfg_classic))
        .connect(sn.clone(), tcp)
        .await;
    assert!(
        classic_res.is_err(),
        "pq-only accepted a classical-only client"
    );

    let cfg_pq = ClientConfig::builder_with_provider(Arc::new(provider::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp2 = TcpStream::connect(addr2).await.unwrap();
    let tls2 = TlsConnector::from(Arc::new(cfg_pq))
        .connect(sn, tcp2)
        .await
        .expect("pq-only refused a post-quantum client");
    assert_eq!(
        tls2.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::X25519MLKEM768
    );
}

#[tokio::test]
async fn test_doh() {
    let r = test_resolver("127.0.0.0/8");
    let roots = test_cert(&r.tls, "doh");

    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(serve_doh(Arc::clone(&r), l, false));

    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sn = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    let tls_stream = connector.connect(sn, tcp).await.unwrap();
    assert_eq!(
        tls_stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        tls_stream.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice())
    );

    let io = TokioIo::new(tls_stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let q = localhost_query();
    let encoded = URL_SAFE_NO_PAD.encode(&q);

    // GET /dns-query?dns=...
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("https://{addr}/dns-query?dns={encoded}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/dns-message"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_answers_localhost(&body);

    // POST /dns-query
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{addr}/dns-query"))
        .header(header::CONTENT_TYPE, "application/dns-message")
        .body(Full::new(Bytes::from(q.clone())))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_answers_localhost(&body);

    // Negative HTTP checks
    let bad_cases = [
        (
            "bad base64",
            Request::builder()
                .method(Method::GET)
                .uri(format!("https://{addr}/dns-query?dns=!!!"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "wrong type",
            Request::builder()
                .method(Method::POST)
                .uri(format!("https://{addr}/dns-query"))
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Full::new(Bytes::from(q.clone())))
                .unwrap(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            "short",
            Request::builder()
                .method(Method::POST)
                .uri(format!("https://{addr}/dns-query"))
                .header(header::CONTENT_TYPE, "application/dns-message")
                .body(Full::new(Bytes::from(q[..5].to_vec())))
                .unwrap(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "wrong method",
            Request::builder()
                .method(Method::PUT)
                .uri(format!("https://{addr}/dns-query"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            "wrong path",
            Request::builder()
                .method(Method::GET)
                .uri(format!("https://{addr}/"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
            StatusCode::NOT_FOUND,
        ),
    ];
    for (label, req, expected_status) in bad_cases {
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), expected_status, "{label}");
    }
}

#[tokio::test]
async fn test_doh_refuses_outside_allow_list() {
    let r = test_resolver("10.0.0.0/8");
    let roots = test_cert(&r.tls, "doh-acl");

    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(serve_doh(Arc::clone(&r), l, false));

    let cfg = ClientConfig::builder_with_provider(Arc::new(provider::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sn = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    let res = timeout(Duration::from_secs(2), connector.connect(sn, tcp)).await;
    if let Ok(Ok(_)) = res {
        panic!("client outside allow list was served");
    }
}
