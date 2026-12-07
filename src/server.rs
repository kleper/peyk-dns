use crate::dns::{CLIENT_TIMEOUT, TYPE_A, build_query, must_name, parse_msg};
use crate::resolver::Resolver;
use arc_swap::ArcSwapOption;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, header};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as HttpBuilder;
use rustls::NamedGroup;
use rustls::crypto::aws_lc_rs as provider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

#[derive(Debug)]
struct DynamicCertResolver(Arc<ArcSwapOption<CertifiedKey>>);

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.load_full()
    }
}

pub struct TlsState {
    cert: Arc<ArcSwapOption<CertifiedKey>>,
    pub pq_conns: AtomicU64,
    pub classic_conns: AtomicU64,
}

impl Default for TlsState {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsState {
    pub fn new() -> Self {
        Self {
            cert: Arc::new(ArcSwapOption::empty()),
            pq_conns: AtomicU64::new(0),
            classic_conns: AtomicU64::new(0),
        }
    }

    pub fn has_cert(&self) -> bool {
        self.cert.load().is_some()
    }

    pub fn load_certificate(&self, cert_file: &str, key_file: &str) -> Result<(), String> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_file)
            .map_err(|e| format!("loading the TLS certificate: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("loading the TLS certificate: {e}"))?;
        if certs.is_empty() {
            return Err("loading the TLS certificate: no certificates found".to_string());
        }
        let key = PrivateKeyDer::from_pem_file(key_file)
            .map_err(|e| format!("loading the TLS certificate: {e}"))?;
        let signing_key = provider::default_provider()
            .key_provider
            .load_private_key(key)
            .map_err(|e| format!("loading the TLS certificate: {e}"))?;
        let ck = CertifiedKey::new(certs, signing_key);
        self.cert.store(Some(Arc::new(ck)));
        Ok(())
    }

    pub fn tls_config(&self, pq_only: bool, alpn: &[&[u8]]) -> rustls::ServerConfig {
        let mut crypto_provider = provider::default_provider();
        crypto_provider.kx_groups = if pq_only {
            vec![provider::kx_group::X25519MLKEM768]
        } else {
            vec![
                provider::kx_group::X25519MLKEM768,
                provider::kx_group::X25519,
                provider::kx_group::SECP256R1,
            ]
        };
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 supported")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(DynamicCertResolver(Arc::clone(&self.cert))));
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        cfg
    }

    fn record_group(&self, is_pq: bool) {
        if is_pq {
            self.pq_conns.fetch_add(1, Ordering::Relaxed);
        } else {
            self.classic_conns.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub async fn serve_udp(r: Arc<Resolver>, sock: Arc<UdpSocket>) {
    let mut buf = [0u8; 4096];
    loop {
        let (n, from) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => continue,
        };
        if from.port() == 0 || !r.clients.load().allows(from.ip()) {
            continue;
        }
        let Ok(permit) = Arc::clone(&r.udp_slots).try_acquire_owned() else {
            continue;
        };
        let pkt = buf[..n].to_vec();
        let res = Arc::clone(&r);
        let sk = Arc::clone(&sock);
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(resp) = res.handle(&pkt, true, from.ip()).await {
                let _ = sk.send_to(&resp, from).await;
            }
        });
    }
}

pub async fn serve_tcp(r: Arc<Resolver>, listener: TcpListener) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if !r.clients.load().allows(peer.ip()) {
            continue;
        }
        let Ok(permit) = Arc::clone(&r.tcp_slots).try_acquire_owned() else {
            continue;
        };
        let res = Arc::clone(&r);
        tokio::spawn(async move {
            let _permit = permit;
            handle_dns_stream(res, stream, peer.ip()).await;
        });
    }
}

pub async fn serve_dot(r: Arc<Resolver>, listener: TcpListener, pq_only: bool) {
    let acceptor = TlsAcceptor::from(Arc::new(r.tls.tls_config(pq_only, &[b"dot"])));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if !r.clients.load().allows(peer.ip()) {
            continue;
        }
        let Ok(permit) = Arc::clone(&r.tcp_slots).try_acquire_owned() else {
            continue;
        };
        let res = Arc::clone(&r);
        let acc = acceptor.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls_stream)) = timeout(Duration::from_secs(10), acc.accept(stream)).await
            else {
                return;
            };
            let is_pq = tls_stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .is_some_and(|g| g.name() == NamedGroup::X25519MLKEM768);
            res.tls.record_group(is_pq);
            handle_dns_stream(res, tls_stream, peer.ip()).await;
        });
    }
}

async fn handle_dns_stream<S>(r: Arc<Resolver>, mut stream: S, client: IpAddr)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let io_timeout = CLIENT_TIMEOUT + Duration::from_secs(2);
    let mut lb = [0u8; 2];
    for _ in 0..100 {
        let Ok(Ok(_)) = timeout(io_timeout, stream.read_exact(&mut lb)).await else {
            return;
        };
        let len = u16::from_be_bytes(lb) as usize;
        let mut req = vec![0u8; len];
        let Ok(Ok(_)) = timeout(io_timeout, stream.read_exact(&mut req)).await else {
            return;
        };
        let Some(resp) = r.handle(&req, false, client).await else {
            return;
        };
        let mut out = Vec::with_capacity(2 + resp.len());
        out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        out.extend_from_slice(&resp);
        let Ok(Ok(_)) = timeout(io_timeout, stream.write_all(&out)).await else {
            return;
        };
        let _ = stream.flush().await;
    }
}

pub async fn serve_doh(r: Arc<Resolver>, listener: TcpListener, pq_only: bool) {
    let acceptor = TlsAcceptor::from(Arc::new(r.tls.tls_config(pq_only, &[b"h2", b"http/1.1"])));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if !r.clients.load().allows(peer.ip()) {
            continue;
        }
        let res = Arc::clone(&r);
        let acc = acceptor.clone();
        tokio::spawn(async move {
            let Ok(Ok(tls_stream)) = timeout(Duration::from_secs(10), acc.accept(stream)).await
            else {
                return;
            };
            let is_pq = tls_stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .is_some_and(|g| g.name() == NamedGroup::X25519MLKEM768);
            let io = TokioIo::new(tls_stream);
            let svc = service_fn(move |req: Request<Incoming>| {
                let r = Arc::clone(&res);
                async move { Ok::<_, hyper::Error>(doh_handler(r, req, peer.ip(), is_pq).await) }
            });
            let mut builder = HttpBuilder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .max_buf_size(16 << 10);
            builder
                .http2()
                .timer(TokioTimer::new())
                .keep_alive_interval(Some(Duration::from_secs(30)))
                .keep_alive_timeout(Duration::from_secs(20));
            let _ = builder.serve_connection(io, svc).await;
        });
    }
}

fn text_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap()
}

async fn doh_handler(
    r: Arc<Resolver>,
    req: Request<Incoming>,
    client: IpAddr,
    is_pq: bool,
) -> Response<Full<Bytes>> {
    r.tls.record_group(is_pq);
    if req.uri().path() != "/dns-query" {
        return text_response(StatusCode::NOT_FOUND, "404 page not found");
    }

    let msg: Vec<u8> = match *req.method() {
        Method::GET => {
            let query = req.uri().query().unwrap_or("");
            let dns_param = query
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .find(|(k, _)| *k == "dns")
                .map(|(_, v)| v);
            let Some(q) = dns_param else {
                return text_response(StatusCode::BAD_REQUEST, "missing or bad dns parameter");
            };
            let Ok(b) = URL_SAFE_NO_PAD.decode(q.as_bytes()) else {
                return text_response(StatusCode::BAD_REQUEST, "missing or bad dns parameter");
            };
            if b.is_empty() {
                return text_response(StatusCode::BAD_REQUEST, "missing or bad dns parameter");
            }
            b
        }
        Method::POST => {
            let ct = req
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if ct != "application/dns-message" {
                return text_response(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "use Content-Type: application/dns-message",
                );
            }
            let limited = Limited::new(req.into_body(), 65536);
            let Ok(collected) = limited.collect().await else {
                return text_response(StatusCode::BAD_REQUEST, "bad request body");
            };
            let b = collected.to_bytes();
            if b.is_empty() || b.len() > 65535 {
                return text_response(StatusCode::BAD_REQUEST, "bad request body");
            }
            b.to_vec()
        }
        _ => {
            return Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(header::ALLOW, "GET, POST")
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Full::new(Bytes::from_static(b"use GET or POST")))
                .unwrap();
        }
    };

    if msg.len() < 12 {
        return text_response(StatusCode::BAD_REQUEST, "message too short");
    }

    let Some(resp) = r.handle(&msg, false, client).await else {
        return text_response(StatusCode::BAD_REQUEST, "not a DNS query");
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/dns-message")
        .header(header::CACHE_CONTROL, "max-age=0")
        .body(Full::new(Bytes::from(resp)))
        .unwrap()
}

/// Sends a `localhost A` DNS probe over UDP to verify a running resolver.
pub async fn run_healthcheck(addr: &str) -> Result<(), String> {
    let target: SocketAddr = addr
        .parse()
        .map_err(|e| format!("bad -healthcheck address {addr:?}: {e}"))?;
    let bind_addr: SocketAddr = if target.is_ipv4() {
        "127.0.0.1:0".parse().unwrap()
    } else {
        "[::1]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("healthcheck bind failed: {e}"))?;
    sock.connect(target)
        .await
        .map_err(|e| format!("healthcheck connect failed: {e}"))?;
    let (mut q, id, _) = build_query(&must_name("localhost"), TYPE_A, false, &[], false);
    q[2] |= 0x01; // RD=1
    sock.send(&q)
        .await
        .map_err(|e| format!("healthcheck send failed: {e}"))?;
    let mut buf = [0u8; 512];
    let n = timeout(Duration::from_secs(2), sock.recv(&mut buf))
        .await
        .map_err(|_| "healthcheck timed out".to_string())?
        .map_err(|e| format!("healthcheck recv failed: {e}"))?;
    let m = parse_msg(&buf[..n]).map_err(|_| "healthcheck malformed reply".to_string())?;
    if m.id != id || m.an.is_empty() || m.an[0].data != [127, 0, 0, 1] {
        return Err("healthcheck unexpected DNS answer".to_string());
    }
    Ok(())
}

pub fn is_addr_in_use(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::AddrInUse
}
