use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use bytes::Buf;
use cobalt769::{Ciphertext, PublicKey, SecretKey, Seed, decaps, encaps, keygen_from_seed};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, ServerConfig};
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{NamedGroup, RootCertStore};
use tokio::net::UdpSocket;

const COBALT769_GROUP: NamedGroup = NamedGroup::Unknown(0xfe30);

#[derive(Debug)]
struct Cobalt769KxGroup;

struct Cobalt769ActiveKx {
    pk: PublicKey,
    sk: SecretKey,
}

impl ActiveKeyExchange for Cobalt769ActiveKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let ct = Ciphertext::try_from(peer_pub_key)
            .map_err(|_| rustls::Error::General("invalid cobalt769 ciphertext".into()))?;
        let ss = decaps(&self.sk, &ct);
        Ok(SharedSecret::from(ss.as_bytes().as_slice()))
    }
    fn pub_key(&self) -> &[u8] {
        self.pk.as_bytes()
    }
    fn group(&self) -> NamedGroup {
        COBALT769_GROUP
    }
}

impl SupportedKxGroup for Cobalt769KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let seed = Seed::generate().map_err(|_| rustls::Error::General("entropy failed".into()))?;
        let (pk, sk) = keygen_from_seed(&seed);
        Ok(Box::new(Cobalt769ActiveKx { pk, sk }))
    }
    fn start_and_complete(
        &self,
        client_share: &[u8],
    ) -> Result<rustls::crypto::CompletedKeyExchange, rustls::Error> {
        let pk = PublicKey::try_from(client_share)
            .map_err(|_| rustls::Error::General("invalid cobalt769 pk".into()))?;
        let (ct, ss) = encaps(&pk).map_err(|_| rustls::Error::General("encaps failed".into()))?;
        Ok(rustls::crypto::CompletedKeyExchange {
            group: COBALT769_GROUP,
            pub_key: ct.as_bytes().to_vec(),
            secret: SharedSecret::from(ss.as_bytes().as_slice()),
        })
    }
    fn name(&self) -> NamedGroup {
        COBALT769_GROUP
    }
    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }
}

static COBALT769_KX: Cobalt769KxGroup = Cobalt769KxGroup;

#[derive(Default)]
struct UdpStats {
    c2s_pkts: AtomicUsize,
    c2s_bytes: AtomicUsize,
    s2c_pkts: AtomicUsize,
    s2c_bytes: AtomicUsize,
    initial_c2s_pkts: AtomicUsize,
}

async fn spawn_udp_proxy(target: SocketAddr) -> (SocketAddr, Arc<UdpStats>, tokio::task::JoinHandle<()>) {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    back.connect(target).await.unwrap();
    let proxy_addr = front.local_addr().unwrap();
    let stats = Arc::new(UdpStats::default());
    let stats_c = Arc::clone(&stats);
    let stats_s = Arc::clone(&stats);

    let client_addr: Arc<tokio::sync::Mutex<Option<SocketAddr>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    let client_addr_s = Arc::clone(&client_addr);
    let front_s = Arc::clone(&front);
    let back_s = Arc::clone(&back);

    let handle = tokio::spawn(async move {
        let f_c = Arc::clone(&front);
        let b_c = Arc::clone(&back);
        let t1 = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, src)) = f_c.recv_from(&mut buf).await {
                *client_addr.lock().await = Some(src);
                stats_c.c2s_pkts.fetch_add(1, Ordering::Relaxed);
                stats_c.c2s_bytes.fetch_add(n, Ordering::Relaxed);
                // Count QUIC Initial packets (long header 0x80 set, packet type 0x00)
                if n > 0 && (buf[0] & 0xf0) == 0xc0 {
                    stats_c.initial_c2s_pkts.fetch_add(1, Ordering::Relaxed);
                }
                let _ = b_c.send(&buf[..n]).await;
            }
        });
        let t2 = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok(n) = back_s.recv(&mut buf).await {
                if let Some(dst) = *client_addr_s.lock().await {
                    stats_s.s2c_pkts.fetch_add(1, Ordering::Relaxed);
                    stats_s.s2c_bytes.fetch_add(n, Ordering::Relaxed);
                    let _ = front_s.send_to(&buf[..n], dst).await;
                }
            }
        });
        let _ = tokio::join!(t1, t2);
    });
    (proxy_addr, stats, handle)
}

async fn bench_quic_and_h3(
    label: &str,
    kx: &'static dyn SupportedKxGroup,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    run_h3: bool,
) {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx];
    let provider = Arc::new(provider);

    let mut srv_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    srv_tls.alpn_protocols = vec![b"h3".to_vec()];

    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut cli_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cli_tls.alpn_protocols = vec![b"h3".to_vec()];

    let server_cfg = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(srv_tls).unwrap()));
    let client_cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(cli_tls).unwrap()));

    let server_ep = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        while let Some(inc) = server_ep.accept().await {
            let conn = inc.await.unwrap();
            if run_h3 {
                tokio::spawn(async move {
                    let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                        .await
                        .unwrap();
                    if let Ok(Some(resolver)) = h3_conn.accept().await {
                        if let Ok((_, mut stream)) = resolver.resolve_request().await {
                            let resp = http::Response::builder().status(200).body(()).unwrap();
                            stream.send_response(resp).await.unwrap();
                            stream.send_data(bytes::Bytes::from_static(b"ok-cobalt769")).await.unwrap();
                            stream.finish().await.unwrap();
                            let _ = h3_conn.accept().await;
                        }
                    }
                });
            }
        }
    });

    let mut times = Vec::new();
    let mut last_init = 0;
    let mut last_c2s_b = 0;
    let mut last_s2c_b = 0;
    let mut last_pkts = 0;

    let runs = 15;
    for _ in 0..runs {
        let (proxy_addr, stats, proxy_handle) = spawn_udp_proxy(server_addr).await;
        let mut client_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(client_cfg.clone());

        let t0 = Instant::now();
        let conn = client_ep.connect(proxy_addr, "cobalt769.org").unwrap().await.unwrap();
        if run_h3 {
            let (mut driver, mut send_req) =
                h3::client::new(h3_quinn::Connection::new(conn.clone())).await.unwrap();
            let drv = tokio::spawn(async move {
                let _ = futures_util_poll(&mut driver).await;
            });
            let req = http::Request::builder()
                .uri("https://cobalt769.org/")
                .body(())
                .unwrap();
            let mut stream = send_req.send_request(req).await.unwrap();
            stream.finish().await.unwrap();
            let resp = stream.recv_response().await.unwrap();
            assert_eq!(resp.status(), 200);
            let mut body = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                while chunk.has_remaining() {
                    let b = chunk.chunk();
                    body.extend_from_slice(b);
                    let len = b.len();
                    chunk.advance(len);
                }
            }
            assert_eq!(body, b"ok-cobalt769");
            drv.abort();
        }
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        times.push(elapsed_ms);

        conn.close(0u32.into(), b"done");
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        last_init = stats.initial_c2s_pkts.load(Ordering::Relaxed);
        last_c2s_b = stats.c2s_bytes.load(Ordering::Relaxed);
        last_s2c_b = stats.s2c_bytes.load(Ordering::Relaxed);
        last_pkts = stats.c2s_pkts.load(Ordering::Relaxed) + stats.s2c_pkts.load(Ordering::Relaxed);
        proxy_handle.abort();
    }

    srv_task.abort();
    times.sort_by(|a, b| a.total_cmp(b));
    let med = times[runs / 2];
    println!(
        "{:<24} {:>10} {:>9} B {:>9} B {:>10} B {:>7} {:>8.2} ms",
        label,
        last_init,
        last_c2s_b,
        last_s2c_b,
        last_c2s_b + last_s2c_b,
        last_pkts,
        med
    );
}

async fn futures_util_poll<T, B>(driver: &mut h3::client::Connection<T, B>)
where
    T: h3::quic::Connection<B>,
    B: bytes::Buf,
{
    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
}

#[tokio::main]
async fn main() {
    let certified = rcgen::generate_simple_self_signed(vec!["cobalt769.org".to_string()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());

    let groups: Vec<(&str, &'static dyn SupportedKxGroup)> = vec![
        ("X25519 (classical)", aws_lc_rs::kx_group::X25519),
        ("X25519MLKEM768 (NIST)", aws_lc_rs::kx_group::X25519MLKEM768),
        ("MLKEM768 (NIST pure)", aws_lc_rs::kx_group::MLKEM768),
        ("Cobalt-769 (standalone)", &COBALT769_KX),
    ];

    println!("=== #3 Real QUIC v1 (quinn 0.11 over live UDP sockets, 15 runs) ===");
    println!(
        "{:<24} {:>10} {:>11} {:>11} {:>12} {:>7} {:>11}",
        "Key Exchange", "Init Pkts", "C->S UDP", "S->C UDP", "Total UDP", "Pkts", "Median"
    );
    println!("{}", "-".repeat(92));
    for (label, kx) in &groups {
        bench_quic_and_h3(label, *kx, cert_der.clone(), key_der.clone_key(), false).await;
    }

    println!("\n=== #4 Real HTTP/3 GET / (h3 + h3-quinn over live UDP sockets, 15 runs) ===");
    println!(
        "{:<24} {:>10} {:>11} {:>11} {:>12} {:>7} {:>11}",
        "Key Exchange", "Init Pkts", "C->S UDP", "S->C UDP", "Total UDP", "Pkts", "Median"
    );
    println!("{}", "-".repeat(92));
    for (label, kx) in &groups {
        bench_quic_and_h3(label, *kx, cert_der.clone(), key_der.clone_key(), true).await;
    }
}
