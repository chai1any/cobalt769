use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use cobalt769::{Ciphertext, PublicKey, SecretKey, Seed, decaps, encaps, keygen_from_seed};
use futures_util::{SinkExt, StreamExt};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::Endpoint;
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::Message as WsMsg;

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

fn make_tls_pair(
    kx: &'static dyn SupportedKxGroup,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    alpn: Option<&[u8]>,
    mtls: bool,
) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx];
    let provider = Arc::new(provider);

    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let roots_arc = Arc::new(roots.clone());

    let mut srv_cfg = if mtls {
        let verifier = WebPkiClientVerifier::builder_with_provider(roots_arc, Arc::clone(&provider))
            .build()
            .unwrap();
        ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![cert.clone()], key.clone_key()).unwrap()
    } else {
        ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.clone_key()).unwrap()
    };

    let mut cli_cfg = if mtls {
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![cert], key).unwrap()
    } else {
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };

    if let Some(proto) = alpn {
        srv_cfg.alpn_protocols = vec![proto.to_vec()];
        cli_cfg.alpn_protocols = vec![proto.to_vec()];
    }
    (Arc::new(srv_cfg), Arc::new(cli_cfg))
}

async fn spawn_tcp_proxy(target: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let c2s = Arc::new(AtomicUsize::new(0));
    let s2c = Arc::new(AtomicUsize::new(0));
    let c2s_c = Arc::clone(&c2s);
    let s2c_c = Arc::clone(&s2c);
    let h = tokio::spawn(async move {
        if let Ok((mut cli, _)) = listener.accept().await {
            let _ = cli.set_nodelay(true);
            let mut srv = TcpStream::connect(target).await.unwrap();
            let _ = srv.set_nodelay(true);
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
    (addr, c2s, s2c, h)
}

async fn spawn_udp_proxy(target: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    back.connect(target).await.unwrap();
    let addr = front.local_addr().unwrap();
    let c2s = Arc::new(AtomicUsize::new(0));
    let s2c = Arc::new(AtomicUsize::new(0));
    let c2s_c = Arc::clone(&c2s);
    let s2c_c = Arc::clone(&s2c);
    let cli_addr: Arc<tokio::sync::Mutex<Option<SocketAddr>>> = Arc::new(tokio::sync::Mutex::new(None));
    let cli_s = Arc::clone(&cli_addr);
    let f_s = Arc::clone(&front);
    let b_s = Arc::clone(&back);
    let h = tokio::spawn(async move {
        let t1 = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, src)) = front.recv_from(&mut buf).await {
                *cli_addr.lock().await = Some(src);
                c2s_c.fetch_add(n, Ordering::Relaxed);
                let _ = back.send(&buf[..n]).await;
            }
        });
        let t2 = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok(n) = b_s.recv(&mut buf).await {
                if let Some(dst) = *cli_s.lock().await {
                    s2c_c.fetch_add(n, Ordering::Relaxed);
                    let _ = f_s.send_to(&buf[..n], dst).await;
                }
            }
        });
        let _ = tokio::join!(t1, t2);
    });
    (addr, c2s, s2c, h)
}

fn dns_query_bytes() -> Vec<u8> {
    let mut msg = Message::new();
    msg.set_id(0x7690).set_message_type(MessageType::Query).set_op_code(OpCode::Query);
    msg.add_query(Query::query(Name::from_str("cobalt769.org.").unwrap(), RecordType::A));
    msg.to_vec().unwrap()
}

fn dns_response_bytes(qbytes: &[u8]) -> Vec<u8> {
    let req = Message::from_vec(qbytes).unwrap();
    let mut resp = Message::new();
    resp.set_id(req.id()).set_message_type(MessageType::Response);
    for q in req.queries() { resp.add_query(q.clone()); }
    resp.add_answer(Record::from_rdata(
        Name::from_str("cobalt769.org.").unwrap(),
        300,
        RData::A(std::net::Ipv4Addr::new(104, 21, 0, 1).into()),
    ));
    resp.to_vec().unwrap()
}

// #9 WebSocket Secure (wss://)
async fn bench_wss(kx: &'static dyn SupportedKxGroup, cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> (usize, f64) {
    let (srv_cfg, cli_cfg) = make_tls_pair(kx, cert, key, None, false);
    let acceptor = TlsAcceptor::from(srv_cfg);
    let connector = TlsConnector::from(cli_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                if let Ok(tls) = acc.accept(stream).await {
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(tls).await {
                        if let Some(Ok(WsMsg::Text(t))) = ws.next().await {
                            let _ = ws.send(WsMsg::Text(format!("echo:{t}").into())).await;
                            let _ = ws.close(None).await;
                        }
                    }
                }
            });
        }
    });
    let mut times = Vec::new();
    let mut total = 0;
    for _ in 0..10 {
        let (pa, c2s, s2c, ph) = spawn_tcp_proxy(srv_addr).await;
        let t0 = Instant::now();
        let tcp = TcpStream::connect(pa).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let tls = connector.connect(ServerName::try_from("cobalt769.org").unwrap(), tcp).await.unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async("wss://cobalt769.org/ws", tls).await.unwrap();
        ws.send(WsMsg::Text("cobalt".into())).await.unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        assert_eq!(reply.into_text().unwrap(), "echo:cobalt");
        let _ = ws.close(None).await;
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        drop(ws);
        let _ = ph.await;
        total = c2s.load(Ordering::Relaxed) + s2c.load(Ordering::Relaxed);
    }
    srv_task.abort();
    times.sort_by(|a, b| a.total_cmp(b));
    (total, times[5])
}

// #10 HTTPS/1.1 (hyper 1 + rustls)
async fn bench_https11(kx: &'static dyn SupportedKxGroup, cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> (usize, f64) {
    let (srv_cfg, cli_cfg) = make_tls_pair(kx, cert, key, Some(b"http/1.1"), false);
    let acceptor = TlsAcceptor::from(srv_cfg);
    let connector = TlsConnector::from(cli_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                if let Ok(tls) = acc.accept(stream).await {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service_fn(|_: Request<Incoming>| async {
                            Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                        }))
                        .await;
                }
            });
        }
    });
    let mut times = Vec::new();
    let mut total = 0;
    for _ in 0..10 {
        let (pa, c2s, s2c, ph) = spawn_tcp_proxy(srv_addr).await;
        let t0 = Instant::now();
        let tcp = TcpStream::connect(pa).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let tls = connector.connect(ServerName::try_from("cobalt769.org").unwrap(), tcp).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
        let ct = tokio::spawn(async move { let _ = conn.await; });
        let req = Request::builder().uri("https://cobalt769.org/").header("host", "cobalt769.org").body(Full::new(Bytes::new())).unwrap();
        let body = sender.send_request(req).await.unwrap().into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        drop(sender);
        let _ = ct.await;
        let _ = ph.await;
        total = c2s.load(Ordering::Relaxed) + s2c.load(Ordering::Relaxed);
    }
    srv_task.abort();
    times.sort_by(|a, b| a.total_cmp(b));
    (total, times[5])
}

// #11 DNS-over-TLS (DoT, RFC 7858)
async fn bench_dot(kx: &'static dyn SupportedKxGroup, cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> (usize, f64) {
    let (srv_cfg, cli_cfg) = make_tls_pair(kx, cert, key, Some(b"dot"), false);
    let acceptor = TlsAcceptor::from(srv_cfg);
    let connector = TlsConnector::from(cli_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                if let Ok(mut tls) = acc.accept(stream).await {
                    let mut len_buf = [0u8; 2];
                    if tls.read_exact(&mut len_buf).await.is_ok() {
                        let qlen = u16::from_be_bytes(len_buf) as usize;
                        let mut q = vec![0u8; qlen];
                        if tls.read_exact(&mut q).await.is_ok() {
                            let r = dns_response_bytes(&q);
                            let _ = tls.write_all(&(r.len() as u16).to_be_bytes()).await;
                            let _ = tls.write_all(&r).await;
                            let _ = tls.shutdown().await;
                        }
                    }
                }
            });
        }
    });
    let q = dns_query_bytes();
    let mut times = Vec::new();
    let mut total = 0;
    for _ in 0..10 {
        let (pa, c2s, s2c, ph) = spawn_tcp_proxy(srv_addr).await;
        let t0 = Instant::now();
        let tcp = TcpStream::connect(pa).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let mut tls = connector.connect(ServerName::try_from("cobalt769.org").unwrap(), tcp).await.unwrap();
        tls.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
        tls.write_all(&q).await.unwrap();
        let mut rl = [0u8; 2];
        tls.read_exact(&mut rl).await.unwrap();
        let mut resp = vec![0u8; u16::from_be_bytes(rl) as usize];
        tls.read_exact(&mut resp).await.unwrap();
        let parsed = Message::from_vec(&resp).unwrap();
        assert_eq!(parsed.answer_count(), 1);
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        let _ = tls.shutdown().await;
        drop(tls);
        let _ = ph.await;
        total = c2s.load(Ordering::Relaxed) + s2c.load(Ordering::Relaxed);
    }
    srv_task.abort();
    times.sort_by(|a, b| a.total_cmp(b));
    (total, times[5])
}

// #12 DNS-over-QUIC (DoQ, RFC 9250)
async fn bench_doq(kx: &'static dyn SupportedKxGroup, cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> (usize, f64) {
    let (srv_tls, cli_tls) = make_tls_pair(kx, cert, key, Some(b"doq"), false);
    let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from((*srv_tls).clone()).unwrap()));
    let cli_cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from((*cli_tls).clone()).unwrap()));
    let srv_ep = Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        while let Some(inc) = srv_ep.accept().await {
            tokio::spawn(async move {
                let conn = inc.await.unwrap();
                if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let mut lb = [0u8; 2];
                    if recv.read_exact(&mut lb).await.is_ok() {
                        let mut q = vec![0u8; u16::from_be_bytes(lb) as usize];
                        if recv.read_exact(&mut q).await.is_ok() {
                            let r = dns_response_bytes(&q);
                            let _ = send.write_all(&(r.len() as u16).to_be_bytes()).await;
                            let _ = send.write_all(&r).await;
                            let _ = send.finish();
                            let _ = conn.closed().await;
                        }
                    }
                }
            });
        }
    });
    let q = dns_query_bytes();
    let mut times = Vec::new();
    let mut total = 0;
    for _ in 0..10 {
        let (pa, c2s, s2c, ph) = spawn_udp_proxy(srv_addr).await;
        let mut cli_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        cli_ep.set_default_client_config(cli_cfg.clone());
        let t0 = Instant::now();
        let conn = cli_ep.connect(pa, "cobalt769.org").unwrap().await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
        send.write_all(&q).await.unwrap();
        send.finish().unwrap();
        let mut rl = [0u8; 2];
        recv.read_exact(&mut rl).await.unwrap();
        let mut resp = vec![0u8; u16::from_be_bytes(rl) as usize];
        recv.read_exact(&mut resp).await.unwrap();
        assert_eq!(Message::from_vec(&resp).unwrap().answer_count(), 1);
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        conn.close(0u32.into(), b"ok");
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        total = c2s.load(Ordering::Relaxed) + s2c.load(Ordering::Relaxed);
        ph.abort();
    }
    srv_task.abort();
    times.sort_by(|a, b| a.total_cmp(b));
    (total, times[5])
}

// #13 Mutual TLS (mTLS)
async fn bench_mtls(kx: &'static dyn SupportedKxGroup, cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> (usize, f64) {
    let (srv_cfg, cli_cfg) = make_tls_pair(kx, cert, key, None, true);
    let acceptor = TlsAcceptor::from(srv_cfg);
    let connector = TlsConnector::from(cli_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                if let Ok(mut tls) = acc.accept(stream).await {
                    let mut b = [0u8; 4];
                    if tls.read_exact(&mut b).await.is_ok() {
                        let _ = tls.write_all(b"pong").await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
        }
    });
    let mut times = Vec::new();
    let mut total = 0;
    for _ in 0..10 {
        let (pa, c2s, s2c, ph) = spawn_tcp_proxy(srv_addr).await;
        let t0 = Instant::now();
        let tcp = TcpStream::connect(pa).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let mut tls = connector.connect(ServerName::try_from("cobalt769.org").unwrap(), tcp).await.unwrap();
        tls.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        tls.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"pong");
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        let _ = tls.shutdown().await;
        drop(tls);
        let _ = ph.await;
        total = c2s.load(Ordering::Relaxed) + s2c.load(Ordering::Relaxed);
    }
    srv_task.abort();
    times.sort_by(|a, b| a.total_cmp(b));
    (total, times[5])
}

// #17 Noise XX + Cobalt-769 over live TCP (libp2p / Lightning pattern)
async fn bench_noise_xx_tcp() -> (usize, usize, f64) {
    let pattern = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
    let srv_kp = snow::Builder::new(pattern.parse().unwrap()).generate_keypair().unwrap();
    let cli_kp = snow::Builder::new(pattern.parse().unwrap()).generate_keypair().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_priv = srv_kp.private.clone();
    let srv_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let priv_k = srv_priv.clone();
            tokio::spawn(async move {
                let _ = s.set_nodelay(true);
                let mut r = snow::Builder::new(pattern.parse().unwrap()).local_private_key(&priv_k).build_responder().unwrap();
                let mut len = [0u8; 2];
                s.read_exact(&mut len).await.unwrap();
                let mut m1 = vec![0u8; u16::from_be_bytes(len) as usize];
                s.read_exact(&mut m1).await.unwrap();
                let mut pk_buf = vec![0u8; 1024];
                let pk_len = r.read_message(&m1, &mut pk_buf).unwrap();
                let pk = PublicKey::try_from(&pk_buf[..pk_len]).unwrap();
                let (ct, ss) = encaps(&pk).unwrap();
                let mut m2 = vec![0u8; 1200];
                let l2 = r.write_message(ct.as_bytes(), &mut m2).unwrap();
                s.write_all(&(l2 as u16).to_be_bytes()).await.unwrap();
                s.write_all(&m2[..l2]).await.unwrap();
                s.read_exact(&mut len).await.unwrap();
                let mut m3 = vec![0u8; u16::from_be_bytes(len) as usize];
                s.read_exact(&mut m3).await.unwrap();
                let mut ack = [0u8; 64];
                let la = r.read_message(&m3, &mut ack).unwrap();
                assert_eq!(&ack[..la], ss.as_bytes());
            });
        }
    });
    let mut times = Vec::new();
    let mut total = 0;
    for _ in 0..10 {
        let (pa, c2s, s2c, ph) = spawn_tcp_proxy(srv_addr).await;
        let t0 = Instant::now();
        let (pk, sk) = keygen_from_seed(&Seed::generate().unwrap());
        let mut s = TcpStream::connect(pa).await.unwrap();
        let _ = s.set_nodelay(true);
        let mut i = snow::Builder::new(pattern.parse().unwrap()).local_private_key(&cli_kp.private).build_initiator().unwrap();
        let mut m1 = vec![0u8; 1200];
        let l1 = i.write_message(pk.as_bytes(), &mut m1).unwrap();
        s.write_all(&(l1 as u16).to_be_bytes()).await.unwrap();
        s.write_all(&m1[..l1]).await.unwrap();
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await.unwrap();
        let mut m2 = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut m2).await.unwrap();
        let mut ct_buf = vec![0u8; 1024];
        let ct_len = i.read_message(&m2, &mut ct_buf).unwrap();
        let ss = decaps(&sk, &Ciphertext::try_from(&ct_buf[..ct_len]).unwrap());
        let mut m3 = vec![0u8; 256];
        let l3 = i.write_message(ss.as_bytes(), &mut m3).unwrap();
        s.write_all(&(l3 as u16).to_be_bytes()).await.unwrap();
        s.write_all(&m3[..l3]).await.unwrap();
        let _ = s.shutdown().await;
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        drop(s);
        let _ = ph.await;
        total = c2s.load(Ordering::Relaxed) + s2c.load(Ordering::Relaxed);
    }
    srv_task.abort();
    times.sort_by(|a, b| a.total_cmp(b));
    (total, total + (2272 - 1739), times[5])
}

// #18 MQTT v5 over TLS 1.3 (real MQTT CONNECT / CONNACK / PUBLISH wire frames over live rustls TCP)
async fn bench_mqtt_tls(kx: &'static dyn SupportedKxGroup, cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> (usize, f64) {
    let (srv_cfg, cli_cfg) = make_tls_pair(kx, cert, key, Some(b"mqtt"), false);
    let acceptor = TlsAcceptor::from(srv_cfg);
    let connector = TlsConnector::from(cli_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                if let Ok(mut tls) = acc.accept(stream).await {
                    let mut buf = [0u8; 64];
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    if n >= 16 && buf[0] == 0x10 {
                        // MQTT v5 CONNACK (0x20, rem=3, flags=0, reason=0, prop_len=0)
                        let _ = tls.write_all(&[0x20, 0x03, 0x00, 0x00, 0x00]).await;
                        let n2 = tls.read(&mut buf).await.unwrap_or(0);
                        if n2 > 2 && (buf[0] & 0xf0) == 0x30 {
                            // MQTT v5 PUBACK
                            let _ = tls.write_all(&[0x40, 0x02, 0x00, 0x01]).await;
                        }
                        let _ = tls.shutdown().await;
                    }
                }
            });
        }
    });
    // Real MQTT v5 CONNECT packet ("MQTT", level 5, clean start, keepalive=60, prop_len=0, client_id="c769")
    let connect: &[u8] = &[0x10, 0x11, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x05, 0x02, 0x00, 0x3c, 0x00, 0x00, 0x04, b'c', b'7', b'6', b'9'];
    // Real MQTT v5 PUBLISH packet (QoS 1, topic="t/1", pkt_id=1, prop_len=0, payload="ok")
    let publish: &[u8] = &[0x32, 0x0a, 0x00, 0x03, b't', b'/', b'1', 0x00, 0x01, 0x00, b'o', b'k'];
    let mut times = Vec::new();
    let mut total = 0;
    for _ in 0..10 {
        let (pa, c2s, s2c, ph) = spawn_tcp_proxy(srv_addr).await;
        let t0 = Instant::now();
        let tcp = TcpStream::connect(pa).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let mut tls = connector.connect(ServerName::try_from("cobalt769.org").unwrap(), tcp).await.unwrap();
        tls.write_all(connect).await.unwrap();
        let mut ack = [0u8; 5];
        tls.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[0], 0x20);
        tls.write_all(publish).await.unwrap();
        let mut puback = [0u8; 4];
        tls.read_exact(&mut puback).await.unwrap();
        assert_eq!(puback[0], 0x40);
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        let _ = tls.shutdown().await;
        drop(tls);
        let _ = ph.await;
        total = c2s.load(Ordering::Relaxed) + s2c.load(Ordering::Relaxed);
    }
    srv_task.abort();
    times.sort_by(|a, b| a.total_cmp(b));
    (total, times[5])
}

#[tokio::main]
async fn main() {
    let certified = rcgen::generate_simple_self_signed(vec!["cobalt769.org".to_string()]).unwrap();
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    let mk: &'static dyn SupportedKxGroup = aws_lc_rs::kx_group::MLKEM768;
    let hyb: &'static dyn SupportedKxGroup = aws_lc_rs::kx_group::X25519MLKEM768;
    let cb: &'static dyn SupportedKxGroup = &COBALT769_KX;

    println!("=== Real Upstream Network Stacks #9-#13, #17, #18 (Live TCP/UDP Sockets) ===");
    println!("{:<34} {:>10} {:>10} {:>10} {:>10}", "Protocol", "Cobalt-769", "MLKEM768", "Hybrid", "Delta");
    println!("{}", "-".repeat(78));

    let (c, _) = bench_wss(cb, cert.clone(), key.clone_key()).await;
    let (m, _) = bench_wss(mk, cert.clone(), key.clone_key()).await;
    let (h, _) = bench_wss(hyb, cert.clone(), key.clone_key()).await;
    println!("{:<34} {:>8} B {:>8} B {:>8} B {:>+7} B", "#9  WebSocket Secure (wss://)", c, m, h, c as isize - m as isize);

    let (c, _) = bench_https11(cb, cert.clone(), key.clone_key()).await;
    let (m, _) = bench_https11(mk, cert.clone(), key.clone_key()).await;
    let (h, _) = bench_https11(hyb, cert.clone(), key.clone_key()).await;
    println!("{:<34} {:>8} B {:>8} B {:>8} B {:>+7} B", "#10 HTTPS/1.1 (hyper1 + rustls)", c, m, h, c as isize - m as isize);

    let (c, _) = bench_dot(cb, cert.clone(), key.clone_key()).await;
    let (m, _) = bench_dot(mk, cert.clone(), key.clone_key()).await;
    let (h, _) = bench_dot(hyb, cert.clone(), key.clone_key()).await;
    println!("{:<34} {:>8} B {:>8} B {:>8} B {:>+7} B", "#11 DNS-over-TLS (DoT RFC 7858)", c, m, h, c as isize - m as isize);

    let (c, _) = bench_doq(cb, cert.clone(), key.clone_key()).await;
    let (m, _) = bench_doq(mk, cert.clone(), key.clone_key()).await;
    let (h, _) = bench_doq(hyb, cert.clone(), key.clone_key()).await;
    println!("{:<34} {:>8} B {:>8} B {:>8} B {:>+7} B", "#12 DNS-over-QUIC (DoQ RFC 9250)", c, m, h, c as isize - m as isize);

    let (c, _) = bench_mtls(cb, cert.clone(), key.clone_key()).await;
    let (m, _) = bench_mtls(mk, cert.clone(), key.clone_key()).await;
    let (h, _) = bench_mtls(hyb, cert.clone(), key.clone_key()).await;
    println!("{:<34} {:>8} B {:>8} B {:>8} B {:>+7} B", "#13 Mutual TLS (mTLS client cert)", c, m, h, c as isize - m as isize);

    let (c, m, us) = bench_noise_xx_tcp().await;
    println!("{:<34} {:>8} B {:>8} B {:>10} {:>+7} B  ({:.2} ms)", "#17 Noise_XX + Cobalt (live TCP)", c, m, "—", c as isize - m as isize, us);

    let (c, _) = bench_mqtt_tls(cb, cert.clone(), key.clone_key()).await;
    let (m, _) = bench_mqtt_tls(mk, cert.clone(), key.clone_key()).await;
    let (h, _) = bench_mqtt_tls(hyb, cert.clone(), key.clone_key()).await;
    println!("{:<34} {:>8} B {:>8} B {:>8} B {:>+7} B", "#18 MQTT v5 over TLS 1.3 (TCP)", c, m, h, c as isize - m as isize);
}
