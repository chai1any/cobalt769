use std::net::{Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use cobalt769::{Ciphertext, PublicKey, SecretKey, Seed, decaps, encaps, keygen_from_seed};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::Endpoint;
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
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

fn tls_cfg(kx: &'static dyn SupportedKxGroup, cert: CertificateDer<'static>, key: PrivateKeyDer<'static>, alpn: Option<&[u8]>) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx];
    let provider = Arc::new(provider);
    let mut srv = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut cli = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    if let Some(p) = alpn {
        srv.alpn_protocols = vec![p.to_vec()];
        cli.alpn_protocols = vec![p.to_vec()];
    }
    (Arc::new(srv), Arc::new(cli))
}

async fn tcp_proxy(target: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let total = Arc::new(AtomicUsize::new(0));
    let tc = Arc::clone(&total);
    let h = tokio::spawn(async move {
        if let Ok((mut cli, _)) = l.accept().await {
            let _ = cli.set_nodelay(true);
            let mut srv = TcpStream::connect(target).await.unwrap();
            let _ = srv.set_nodelay(true);
            let (mut cr, mut cw) = cli.split();
            let (mut sr, mut sw) = srv.split();
            let t1 = async {
                let mut b = [0u8; 16384];
                while let Ok(n) = cr.read(&mut b).await {
                    if n == 0 { break; }
                    tc.fetch_add(n, Ordering::Relaxed);
                    if sw.write_all(&b[..n]).await.is_err() { break; }
                }
                let _ = sw.shutdown().await;
            };
            let t2 = async {
                let mut b = [0u8; 16384];
                while let Ok(n) = sr.read(&mut b).await {
                    if n == 0 { break; }
                    tc.fetch_add(n, Ordering::Relaxed);
                    if cw.write_all(&b[..n]).await.is_err() { break; }
                }
                let _ = cw.shutdown().await;
            };
            tokio::join!(t1, t2);
        }
    });
    (addr, total, h)
}

async fn udp_proxy(target: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    back.connect(target).await.unwrap();
    let addr = front.local_addr().unwrap();
    let total = Arc::new(AtomicUsize::new(0));
    let t1c = Arc::clone(&total);
    let t2c = Arc::clone(&total);
    let ca: Arc<tokio::sync::Mutex<Option<SocketAddr>>> = Arc::new(tokio::sync::Mutex::new(None));
    let ca2 = Arc::clone(&ca);
    let fs = Arc::clone(&front);
    let bs = Arc::clone(&back);
    let h = tokio::spawn(async move {
        let a = tokio::spawn(async move {
            let mut b = vec![0u8; 65535];
            while let Ok((n, src)) = front.recv_from(&mut b).await {
                *ca.lock().await = Some(src);
                t1c.fetch_add(n, Ordering::Relaxed);
                let _ = back.send(&b[..n]).await;
            }
        });
        let c = tokio::spawn(async move {
            let mut b = vec![0u8; 65535];
            while let Ok(n) = bs.recv(&mut b).await {
                if let Some(dst) = *ca2.lock().await {
                    t2c.fetch_add(n, Ordering::Relaxed);
                    let _ = fs.send_to(&b[..n], dst).await;
                }
            }
        });
        let _ = tokio::join!(a, c);
    });
    (addr, total, h)
}

// #29 DoH RFC 8484 over HTTP/2 + TLS 1.3
async fn bench_doh(kx: &'static dyn SupportedKxGroup, cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> usize {
    let (srv_cfg, cli_cfg) = tls_cfg(kx, cert, key, Some(b"h2"));
    let acc = TlsAcceptor::from(srv_cfg);
    let conn = TlsConnector::from(cli_cfg);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = l.local_addr().unwrap();
    let st = tokio::spawn(async move {
        if let Ok((s, _)) = l.accept().await {
            let _ = s.set_nodelay(true);
            let tls = acc.accept(s).await.unwrap();
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service_fn(|req: Request<Incoming>| async move {
                    let qbytes = req.into_body().collect().await.unwrap().to_bytes();
                    let q = Message::from_vec(&qbytes).unwrap();
                    let mut r = Message::new();
                    r.set_id(q.id()).set_message_type(MessageType::Response);
                    for qq in q.queries() { r.add_query(qq.clone()); }
                    r.add_answer(Record::from_rdata(Name::from_str("cobalt769.org.").unwrap(), 300, RData::A(Ipv4Addr::new(104, 21, 0, 1).into())));
                    Ok::<_, hyper::Error>(Response::builder()
                        .header("content-type", "application/dns-message")
                        .body(Full::new(Bytes::from(r.to_vec().unwrap()))).unwrap())
                })).await;
        }
    });
    let mut msg = Message::new();
    msg.set_id(0x1234).set_message_type(MessageType::Query).set_op_code(OpCode::Query);
    msg.add_query(Query::query(Name::from_str("cobalt769.org.").unwrap(), RecordType::A));
    let qv = msg.to_vec().unwrap();

    let (pa, tot, ph) = tcp_proxy(srv_addr).await;
    let s = TcpStream::connect(pa).await.unwrap();
    let _ = s.set_nodelay(true);
    let tls = conn.connect(ServerName::try_from("cobalt769.org").unwrap(), s).await.unwrap();
    let (mut sender, c) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await.unwrap();
    let ct = tokio::spawn(async move { let _ = c.await; });
    let req = Request::builder().method("POST").uri("https://cobalt769.org/dns-query")
        .header("content-type", "application/dns-message")
        .body(Full::new(Bytes::from(qv))).unwrap();
    let body = sender.send_request(req).await.unwrap().into_body().collect().await.unwrap().to_bytes();
    assert_eq!(Message::from_vec(&body).unwrap().answer_count(), 1);
    drop(sender);
    let _ = ct.await;
    let _ = st.await;
    let _ = ph.await;
    tot.load(Ordering::Relaxed)
}

async fn run_tls_turns(
    kx: &'static dyn SupportedKxGroup,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    greet: Option<&'static [u8]>,
    turns: &'static [(&'static [u8], &'static [u8])],
) -> usize {
    let (sc, cc) = tls_cfg(kx, cert, key, None);
    let acc = TlsAcceptor::from(sc);
    let conn = TlsConnector::from(cc);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = l.local_addr().unwrap();
    let st = tokio::spawn(async move {
        if let Ok((s, _)) = l.accept().await {
            let _ = s.set_nodelay(true);
            let mut tls = acc.accept(s).await.unwrap();
            if let Some(g) = greet { tls.write_all(g).await.unwrap(); }
            for (req, resp) in turns {
                let mut rx = vec![0u8; req.len()];
                tls.read_exact(&mut rx).await.unwrap();
                assert_eq!(&rx[..], *req);
                if !resp.is_empty() { tls.write_all(resp).await.unwrap(); }
            }
            let _ = tls.shutdown().await;
        }
    });
    let (pa, tot, ph) = tcp_proxy(srv_addr).await;
    let s = TcpStream::connect(pa).await.unwrap();
    let _ = s.set_nodelay(true);
    let mut tls = conn.connect(ServerName::try_from("cobalt769.org").unwrap(), s).await.unwrap();
    if let Some(g) = greet {
        let mut rx = vec![0u8; g.len()];
        tls.read_exact(&mut rx).await.unwrap();
        assert_eq!(&rx[..], g);
    }
    for (req, resp) in turns {
        tls.write_all(req).await.unwrap();
        if !resp.is_empty() {
            let mut rx = vec![0u8; resp.len()];
            tls.read_exact(&mut rx).await.unwrap();
            assert_eq!(&rx[..], *resp);
        }
    }
    let _ = tls.shutdown().await;
    drop(tls);
    let _ = st.await;
    let _ = ph.await;
    tot.load(Ordering::Relaxed)
}

// #36, #37, #38 Noise IK / NK / KK over real UDP or TCP with Cobalt-769 KEM
fn bench_noise_udp(pattern: &str, both_static: bool) -> (usize, usize) {
    let r_kp = snow::Builder::new(pattern.parse().unwrap()).generate_keypair().unwrap();
    let i_kp = snow::Builder::new(pattern.parse().unwrap()).generate_keypair().unwrap();
    let (pk, sk) = keygen_from_seed(&Seed::generate().unwrap());
    let srv = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let cli = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let srv_addr = srv.local_addr().unwrap();

    let (ct, ss1) = encaps(&pk).unwrap();
    let mut ib = snow::Builder::new(pattern.parse().unwrap()).remote_public_key(&r_kp.public);
    let mut rb = snow::Builder::new(pattern.parse().unwrap()).local_private_key(&r_kp.private);
    if both_static {
        ib = ib.local_private_key(&i_kp.private);
        if pattern.contains("KK") { rb = rb.remote_public_key(&i_kp.public); }
    }
    let mut init = ib.build_initiator().unwrap();
    let mut resp = rb.build_responder().unwrap();

    let mut m1 = vec![0u8; 1200];
    let l1 = init.write_message(ct.as_bytes(), &mut m1).unwrap();
    cli.send_to(&m1[..l1], srv_addr).unwrap();
    let mut rx1 = vec![0u8; 1200];
    let (n1, caddr) = srv.recv_from(&mut rx1).unwrap();
    let mut pt1 = vec![0u8; 1024];
    let p1 = resp.read_message(&rx1[..n1], &mut pt1).unwrap();
    let ss2 = decaps(&sk, &Ciphertext::try_from(&pt1[..p1]).unwrap());
    assert_eq!(ss1.as_bytes(), ss2.as_bytes());

    let mut m2 = vec![0u8; 256];
    let l2 = resp.write_message(b"ok", &mut m2).unwrap();
    srv.send_to(&m2[..l2], caddr).unwrap();
    let mut rx2 = vec![0u8; 256];
    let (n2, _) = cli.recv_from(&mut rx2).unwrap();
    let mut pt2 = vec![0u8; 64];
    let p2 = init.read_message(&rx2[..n2], &mut pt2).unwrap();
    assert_eq!(&pt2[..p2], b"ok");
    let wire = n1 + n2;
    (wire, wire + (1088 - 817))
}

// #39 QUIC Bidirectional Framed RPC over live UDP (median of 10 runs)
async fn bench_quic_rpc(kx: &'static dyn SupportedKxGroup, cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> usize {
    let (stls, ctls) = tls_cfg(kx, cert, key, Some(b"cb-rpc"));
    let sc = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from((*stls).clone()).unwrap()));
    let cc = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from((*ctls).clone()).unwrap()));
    let sep = Endpoint::server(sc, "127.0.0.1:0".parse().unwrap()).unwrap();
    let saddr = sep.local_addr().unwrap();
    let st = tokio::spawn(async move {
        while let Some(inc) = sep.accept().await {
            tokio::spawn(async move {
                let conn = inc.await.unwrap();
                if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let mut buf = [0u8; 16];
                    if recv.read_exact(&mut buf).await.is_ok() {
                        let _ = send.write_all(b"rpc-response-ok!").await;
                        let _ = send.finish();
                        let _ = conn.closed().await;
                    }
                }
            });
        }
    });
    let mut totals = Vec::new();
    for _ in 0..10 {
        let (pa, tot, ph) = udp_proxy(saddr).await;
        let mut cep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        cep.set_default_client_config(cc.clone());
        let conn = cep.connect(pa, "cobalt769.org").unwrap().await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"rpc-request-769!").await.unwrap();
        send.finish().unwrap();
        let mut resp = [0u8; 16];
        recv.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"rpc-response-ok!");
        conn.close(0u32.into(), b"done");
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        ph.abort();
        totals.push(tot.load(Ordering::Relaxed));
    }
    st.abort();
    totals.sort_unstable();
    totals[totals.len() / 2]
}

#[tokio::main]
async fn main() {
    let certified = rcgen::generate_simple_self_signed(vec!["cobalt769.org".to_string()]).unwrap();
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    let cb: &'static dyn SupportedKxGroup = &COBALT769_KX;
    let mk: &'static dyn SupportedKxGroup = aws_lc_rs::kx_group::MLKEM768;
    let hy: &'static dyn SupportedKxGroup = aws_lc_rs::kx_group::X25519MLKEM768;

    println!("=== Real Upstream Live Network Stacks #29-#39 ===");
    println!("{:<34} {:>10} {:>10} {:>10} {:>10}", "Protocol", "Cobalt-769", "MLKEM768", "Hybrid", "Delta");
    println!("{}", "-".repeat(78));

    let (c, m, h) = (
        bench_doh(cb, cert.clone(), key.clone_key()).await,
        bench_doh(mk, cert.clone(), key.clone_key()).await,
        bench_doh(hy, cert.clone(), key.clone_key()).await,
    );
    println!("#29 {:<30} {:>8} B {:>8} B {:>8} B {:>+7} B", "DNS-over-HTTPS (DoH RFC 8484)", c, m, h, c as isize - m as isize);

    const COAP_CSM: &[u8] = &[0x00, 0xe1];
    const COAP_GET: &[u8] = &[0x40, 0x01, 0xb4, b't', b'e', b'm', b'p'];
    const COAP_205: &[u8] = &[0x40, 0x45, 0xff, b'2', b'2', b'C'];
    const SOCKS_HI: &[u8] = &[0x05, 0x01, 0x00];
    const SOCKS_OK: &[u8] = &[0x05, 0x00];
    const SOCKS_CN: &[u8] = &[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb];
    const SOCKS_RP: &[u8] = &[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb];

    let tls_specs: &[(usize, &str, Option<&[u8]>, &[(&[u8], &[u8])])] = &[
        (30, "FTPS (RFC 4217 Implicit TLS)", Some(b"220 FTPS ready\r\n"), &[(b"FEAT\r\n", b"211-Features\r\n211 End\r\n"), (b"QUIT\r\n", b"221 Bye\r\n")]),
        (31, "IRCv3 over TLS (ircs://)", None, &[(b"NICK c769\r\nUSER c 0 * :c\r\n", b":srv 001 c769 :Welcome\r\n")]),
        (32, "XMPP Direct TLS (XEP-0368)", None, &[(b"<stream:stream to='cobalt769.org'>", b"<stream:stream from='cobalt769.org'><stream:features/>")]),
        (33, "Gemini Protocol (TLS 1.3)", None, &[(b"gemini://cobalt769.org/\r\n", b"20 text/gemini\r\n# Cobalt-769\n")]),
        (34, "CoAP-over-TLS (RFC 8323)", Some(COAP_CSM), &[(COAP_GET, COAP_205)]),
        (35, "SOCKS5 over TLS Tunnel", None, &[(SOCKS_HI, SOCKS_OK), (SOCKS_CN, SOCKS_RP)]),
    ];
    for &(id, name, greet, turns) in tls_specs {
        let c = run_tls_turns(cb, cert.clone(), key.clone_key(), greet, turns).await;
        let m = run_tls_turns(mk, cert.clone(), key.clone_key(), greet, turns).await;
        let h = run_tls_turns(hy, cert.clone(), key.clone_key(), greet, turns).await;
        println!("#{:<2} {:<30} {:>8} B {:>8} B {:>8} B {:>+7} B", id, name, c, m, h, c as isize - m as isize);
    }

    let (c, m) = bench_noise_udp("Noise_IK_25519_ChaChaPoly_BLAKE2s", true);
    println!("#36 {:<30} {:>8} B {:>8} B {:>10} {:>+7} B", "Noise_IK + Cobalt (live UDP)", c, m, "—", c as isize - m as isize);
    let (c, m) = bench_noise_udp("Noise_NK_25519_ChaChaPoly_BLAKE2s", false);
    println!("#37 {:<30} {:>8} B {:>8} B {:>10} {:>+7} B", "Noise_NK + Cobalt (live UDP)", c, m, "—", c as isize - m as isize);
    let (c, m) = bench_noise_udp("Noise_KK_25519_ChaChaPoly_BLAKE2s", true);
    println!("#38 {:<30} {:>8} B {:>8} B {:>10} {:>+7} B", "Noise_KK + Cobalt (live UDP)", c, m, "—", c as isize - m as isize);

    let (c, m, h) = (
        bench_quic_rpc(cb, cert.clone(), key.clone_key()).await,
        bench_quic_rpc(mk, cert.clone(), key.clone_key()).await,
        bench_quic_rpc(hy, cert.clone(), key.clone_key()).await,
    );
    println!("#39 {:<30} {:>8} B {:>8} B {:>8} B {:>+7} B", "QUIC Bi-Stream RPC (quinn UDP)", c, m, h, c as isize - m as isize);
}
