use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use cobalt769::{Ciphertext, PublicKey, SecretKey, Seed, decaps, encaps, keygen_from_seed};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const COBALT769_GROUP: NamedGroup = NamedGroup::Unknown(0xfe30);

#[derive(Debug)]
struct Cobalt769KxGroup;
struct Cobalt769ActiveKx { pk: PublicKey, sk: SecretKey }

impl ActiveKeyExchange for Cobalt769ActiveKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let ct = Ciphertext::try_from(peer_pub_key)
            .map_err(|_| rustls::Error::General("invalid ct".into()))?;
        Ok(SharedSecret::from(decaps(&self.sk, &ct).as_bytes().as_slice()))
    }
    fn pub_key(&self) -> &[u8] { self.pk.as_bytes() }
    fn group(&self) -> NamedGroup { COBALT769_GROUP }
}

impl SupportedKxGroup for Cobalt769KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let (pk, sk) = keygen_from_seed(&Seed::generate().unwrap());
        Ok(Box::new(Cobalt769ActiveKx { pk, sk }))
    }
    fn start_and_complete(&self, client_share: &[u8]) -> Result<rustls::crypto::CompletedKeyExchange, rustls::Error> {
        let pk = PublicKey::try_from(client_share).map_err(|_| rustls::Error::General("bad pk".into()))?;
        let (ct, ss) = encaps(&pk).unwrap();
        Ok(rustls::crypto::CompletedKeyExchange {
            group: COBALT769_GROUP,
            pub_key: ct.as_bytes().to_vec(),
            secret: SharedSecret::from(ss.as_bytes().as_slice()),
        })
    }
    fn name(&self) -> NamedGroup { COBALT769_GROUP }
    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> { None }
}
static COBALT769_KX: Cobalt769KxGroup = Cobalt769KxGroup;

async fn spawn_tcp_counter(target: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let c2s = Arc::new(AtomicUsize::new(0));
    let s2c = Arc::new(AtomicUsize::new(0));
    let c2s_c = Arc::clone(&c2s);
    let s2c_c = Arc::clone(&s2c);
    let handle = tokio::spawn(async move {
        if let Ok((mut cli, _)) = listener.accept().await {
            let mut srv = TcpStream::connect(target).await.unwrap();
            let (mut cr, mut cw) = cli.split();
            let (mut sr, mut sw) = srv.split();
            let t1 = async {
                let mut buf = [0u8; 16384];
                while let Ok(n) = cr.read(&mut buf).await {
                    if n == 0 { break; }
                    c2s_c.fetch_add(n, Ordering::Relaxed);
                    if sw.write_all(&buf[..n]).await.is_err() { break; }
                }
                let _ = sw.shutdown().await;
            };
            let t2 = async {
                let mut buf = [0u8; 16384];
                while let Ok(n) = sr.read(&mut buf).await {
                    if n == 0 { break; }
                    s2c_c.fetch_add(n, Ordering::Relaxed);
                    if cw.write_all(&buf[..n]).await.is_err() { break; }
                }
                let _ = cw.shutdown().await;
            };
            tokio::join!(t1, t2);
        }
    });
    (addr, c2s, s2c, handle)
}

async fn bench_h2(label: &str, kx: &'static dyn SupportedKxGroup, cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx];
    let provider = Arc::new(provider);

    let mut srv_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key).unwrap();
    srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut cli_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cli_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(cli_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(stream).await {
                    let io = TokioIo::new(tls);
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service_fn(|_req: Request<Incoming>| async {
                            Ok::<_, hyper::Error>(Response::builder()
                                .header("content-type", "application/grpc")
                                .body(Full::new(Bytes::from_static(b"\x00\x00\x00\x00\x04pong")))
                                .unwrap())
                        }))
                        .await;
                }
            });
        }
    });

    let mut times = Vec::new();
    let mut last_c2s = 0;
    let mut last_s2c = 0;
    let runs = 20;
    for _ in 0..runs {
        let (proxy_addr, c2s, s2c, ph) = spawn_tcp_counter(srv_addr).await;
        let t0 = Instant::now();
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let tls = connector.connect(ServerName::try_from("cobalt769.org").unwrap(), tcp).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await.unwrap();
        let conn_task = tokio::spawn(async move { let _ = conn.await; });
        let req = Request::builder()
            .method("POST")
            .uri("https://cobalt769.org/cobalt.v1.Ping/Call")
            .header("content-type", "application/grpc")
            .body(Full::new(Bytes::from_static(b"\x00\x00\x00\x00\x04ping")))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"\x00\x00\x00\x00\x04pong");
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        drop(sender);
        let _ = conn_task.await;
        let _ = ph.await;
        last_c2s = c2s.load(Ordering::Relaxed);
        last_s2c = s2c.load(Ordering::Relaxed);
    }
    srv_task.abort();
    times.sort_by(|a, b| a.total_cmp(b));
    println!(
        "{:<24} {:>9} B {:>9} B {:>10} B {:>8.2} ms",
        label, last_c2s, last_s2c, last_c2s + last_s2c, times[runs / 2]
    );
}

#[tokio::main]
async fn main() {
    let certified = rcgen::generate_simple_self_signed(vec!["cobalt769.org".to_string()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    println!("=== #6 Real HTTP/2 gRPC RPC (hyper 1 + rustls 0.23 over live TCP, 20 runs) ===");
    println!("{:<24} {:>11} {:>11} {:>12} {:>11}", "Key Exchange", "C->S TCP", "S->C TCP", "Total TCP", "Median");
    println!("{}", "-".repeat(74));
    for (label, kx) in [
        ("X25519 (classical)", aws_lc_rs::kx_group::X25519 as &dyn SupportedKxGroup),
        ("X25519MLKEM768 (NIST)", aws_lc_rs::kx_group::X25519MLKEM768),
        ("MLKEM768 (NIST pure)", aws_lc_rs::kx_group::MLKEM768),
        ("Cobalt-769 (standalone)", &COBALT769_KX),
    ] {
        bench_h2(label, kx, cert_der.clone(), key_der.clone_key()).await;
    }
}
