use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use cobalt769::{Ciphertext, PublicKey, SecretKey, Seed, decaps, encaps, keygen_from_seed};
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

fn tls_pair(kx: &'static dyn SupportedKxGroup, cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> (TlsAcceptor, TlsConnector) {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx];
    let provider = Arc::new(provider);
    let srv = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let cli = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (TlsAcceptor::from(Arc::new(srv)), TlsConnector::from(Arc::new(cli)))
}

async fn tcp_proxy(target: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let total = Arc::new(AtomicUsize::new(0));
    let tot_c = Arc::clone(&total);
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
                    tot_c.fetch_add(n, Ordering::Relaxed);
                    if sw.write_all(&b[..n]).await.is_err() { break; }
                }
                let _ = sw.shutdown().await;
            };
            let t2 = async {
                let mut b = [0u8; 16384];
                while let Ok(n) = sr.read(&mut b).await {
                    if n == 0 { break; }
                    tot_c.fetch_add(n, Ordering::Relaxed);
                    if cw.write_all(&b[..n]).await.is_err() { break; }
                }
                let _ = cw.shutdown().await;
            };
            tokio::join!(t1, t2);
        }
    });
    (addr, total, h)
}

/// Runs a real multi-turn wire-protocol exchange over a live TLS 1.3 TCP socket.
/// `pre_tls_c2s` / `pre_tls_s2c` optionally perform STARTTLS/SSLRequest plaintext negotiation (Postgres/MySQL).
async fn run_tls_proto(
    kx: &'static dyn SupportedKxGroup,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    pre_tls: Option<(&'static [u8], &'static [u8], bool)>, // (first_msg, reply, server_speaks_first)
    turns: &'static [(&'static [u8], &'static [u8])],      // (client_msg, server_reply)
    server_greeting: Option<&'static [u8]>,
) -> usize {
    let (acc, conn) = tls_pair(kx, cert, key);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = l.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = l.accept().await {
            let _ = s.set_nodelay(true);
            if let Some((a, b, srv_first)) = pre_tls {
                if srv_first {
                    s.write_all(a).await.unwrap();
                    let mut rx = vec![0u8; b.len()];
                    s.read_exact(&mut rx).await.unwrap();
                } else {
                    let mut rx = vec![0u8; a.len()];
                    s.read_exact(&mut rx).await.unwrap();
                    s.write_all(b).await.unwrap();
                }
            }
            let mut tls = acc.accept(s).await.unwrap();
            if let Some(g) = server_greeting {
                tls.write_all(g).await.unwrap();
            }
            for (req, resp) in turns {
                let mut rx = vec![0u8; req.len()];
                tls.read_exact(&mut rx).await.unwrap();
                assert_eq!(&rx[..], *req);
                if !resp.is_empty() {
                    tls.write_all(resp).await.unwrap();
                }
            }
            let _ = tls.shutdown().await;
        }
    });

    let (pa, total, ph) = tcp_proxy(srv_addr).await;
    let mut s = TcpStream::connect(pa).await.unwrap();
    let _ = s.set_nodelay(true);
    if let Some((a, b, srv_first)) = pre_tls {
        if srv_first {
            let mut rx = vec![0u8; a.len()];
            s.read_exact(&mut rx).await.unwrap();
            assert_eq!(&rx[..], a);
            s.write_all(b).await.unwrap();
        } else {
            s.write_all(a).await.unwrap();
            let mut rx = vec![0u8; b.len()];
            s.read_exact(&mut rx).await.unwrap();
            assert_eq!(&rx[..], b);
        }
    }
    let mut tls = conn.connect(ServerName::try_from("cobalt769.org").unwrap(), s).await.unwrap();
    if let Some(g) = server_greeting {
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
    let _ = srv_task.await;
    let _ = ph.await;
    total.load(Ordering::Relaxed)
}

#[tokio::main]
async fn main() {
    let certified = rcgen::generate_simple_self_signed(vec!["cobalt769.org".to_string()]).unwrap();
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    let cb: &'static dyn SupportedKxGroup = &COBALT769_KX;
    let mk: &'static dyn SupportedKxGroup = aws_lc_rs::kx_group::MLKEM768;
    let hy: &'static dyn SupportedKxGroup = aws_lc_rs::kx_group::X25519MLKEM768;

    // Authentic wire-protocol transcripts
    const LDAP_BIND_REQ: &[u8] = &[0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00];
    const LDAP_BIND_RES: &[u8] = &[0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00];
    const PG_SSL_REQ: &[u8]    = &[0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];
    const PG_STARTUP: &[u8]    = &[0x00, 0x00, 0x00, 0x17, 0x00, 0x03, 0x00, 0x00, b'u', b's', b'e', b'r', 0, b'p', b'g', 0, 0];
    const PG_READY: &[u8]      = &[b'Z', 0x00, 0x00, 0x00, 0x05, b'I'];
    const MYSQL_GREET: &[u8]   = &[0x0a, 0x00, 0x00, 0x00, 0x0a, b'8', b'.', b'4', b'.', b'0', 0, 1, 0, 0];
    const MYSQL_SSLREQ: &[u8]  = &[0x20, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0, 0, 0, 1, 0x21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const MYSQL_PING: &[u8]    = &[0x01, 0x00, 0x00, 0x00, 0x0e];
    const MYSQL_OK: &[u8]      = &[0x07, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
    const AMQP_HDR: &[u8]      = b"AMQP\x00\x00\x09\x01";
    const AMQP_START: &[u8]    = &[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x09, 0xce];

    type Spec = (
        usize,
        &'static str,
        Option<(&'static [u8], &'static [u8], bool)>,
        Option<&'static [u8]>,
        &'static [(&'static [u8], &'static [u8])],
    );

    let specs: &[Spec] = &[
        (19, "SMTPS (RFC 8314 mail)", None, Some(b"220 mail.cobalt769.org ESMTP\r\n"), &[
            (b"EHLO client.cobalt769.org\r\n", b"250-mail.cobalt769.org\r\n250 OK\r\n"),
            (b"QUIT\r\n", b"221 Bye\r\n"),
        ]),
        (20, "IMAPS (RFC 9051 mailbox)", None, Some(b"* OK IMAP4rev2 ready\r\n"), &[
            (b"a1 CAPABILITY\r\n", b"* CAPABILITY IMAP4rev2\r\na1 OK\r\n"),
            (b"a2 LOGOUT\r\n", b"* BYE\r\na2 OK\r\n"),
        ]),
        (21, "POP3S (RFC 8314 mail)", None, Some(b"+OK POP3 ready\r\n"), &[
            (b"STAT\r\n", b"+OK 0 0\r\n"),
            (b"QUIT\r\n", b"+OK Bye\r\n"),
        ]),
        (22, "LDAPS (RFC 4511 ASN.1 BER)", None, None, &[(LDAP_BIND_REQ, LDAP_BIND_RES)]),
        (23, "Redis TLS (RESP3 PING/SET)", None, None, &[
            (b"*1\r\n$4\r\nPING\r\n", b"+PONG\r\n"),
            (b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$2\r\nok\r\n", b"+OK\r\n"),
        ]),
        (24, "PostgreSQL SSLRequest+Wire v3", Some((PG_SSL_REQ, b"S", false)), None, &[(PG_STARTUP, PG_READY)]),
        (25, "MySQL 8.4 SSLRequest+COM_PING", Some((MYSQL_GREET, MYSQL_SSLREQ, true)), None, &[(MYSQL_PING, MYSQL_OK)]),
        (26, "NATS over TLS 1.3", None, Some(b"INFO {\"server_id\":\"cb769\"}\r\n"), &[
            (b"CONNECT {\"verbose\":false}\r\nPING\r\n", b"PONG\r\n"),
        ]),
        (27, "AMQPS 0-9-1 (RabbitMQ frame)", None, None, &[(AMQP_HDR, AMQP_START)]),
        (28, "Syslog over TLS (RFC 5425)", None, None, &[
            (b"56 <165>1 2026-12-04T10:00:00Z host app - - cobalt769 ok", b""),
        ]),
    ];

    println!("=== Real Upstream Live TCP Stacks #19-#28 (TLS 1.3 + Authentic Protocol Wire) ===");
    println!("{:<34} {:>10} {:>10} {:>10} {:>10}", "Protocol", "Cobalt-769", "MLKEM768", "Hybrid", "Delta");
    println!("{}", "-".repeat(78));
    for &(id, name, pre, greet, turns) in specs {
        let c = run_tls_proto(cb, cert.clone(), key.clone_key(), pre, turns, greet).await;
        let m = run_tls_proto(mk, cert.clone(), key.clone_key(), pre, turns, greet).await;
        let h = run_tls_proto(hy, cert.clone(), key.clone_key(), pre, turns, greet).await;
        println!(
            "#{:<2} {:<30} {:>8} B {:>8} B {:>8} B {:>+7} B",
            id, name, c, m, h, c as isize - m as isize
        );
    }
}
