use std::sync::Arc;
use std::time::Instant;

use cobalt769::{
    Ciphertext, PublicKey, SecretKey, Seed, decaps, encaps, keygen_from_seed,
};
use rustls::crypto::{
    ActiveKeyExchange, SharedSecret, SupportedKxGroup, aws_lc_rs,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, Error, NamedGroup, RootCertStore,
    ServerConfig, ServerConnection,
};

/// Private-use TLS NamedGroup codepoint (0xfe30) for standalone Cobalt-769.
const COBALT769_GROUP: NamedGroup = NamedGroup::Unknown(0xfe30);

#[derive(Debug)]
struct Cobalt769KxGroup;

struct Cobalt769ActiveKx {
    pk: PublicKey,
    sk: SecretKey,
}

impl ActiveKeyExchange for Cobalt769ActiveKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let ct = Ciphertext::try_from(peer_pub_key)
            .map_err(|_| Error::General("invalid cobalt769 ciphertext".into()))?;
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
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let seed = Seed::generate().map_err(|_| Error::General("entropy failed".into()))?;
        let (pk, sk) = keygen_from_seed(&seed);
        Ok(Box::new(Cobalt769ActiveKx { pk, sk }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<rustls::crypto::CompletedKeyExchange, Error> {
        let pk = PublicKey::try_from(client_share)
            .map_err(|_| Error::General("invalid cobalt769 public key".into()))?;
        let (ct, ss) = encaps(&pk).map_err(|_| Error::General("encaps failed".into()))?;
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

struct BenchResult {
    label: &'static str,
    client_hello_bytes: usize,
    server_flight_bytes: usize,
    total_wire_bytes: usize,
    median_us: f64,
    p95_us: f64,
}

fn run_single_handshake(
    client_cfg: &Arc<ClientConfig>,
    server_cfg: &Arc<ServerConfig>,
) -> (usize, usize, usize, f64) {
    let server_name = ServerName::try_from("cobalt769.org").unwrap();
    let t0 = Instant::now();

    let mut client = ClientConnection::new(Arc::clone(client_cfg), server_name).unwrap();
    let mut server = ServerConnection::new(Arc::clone(server_cfg)).unwrap();

    // Flight 1: ClientHello
    let mut c2s_1 = Vec::with_capacity(2048);
    client.write_tls(&mut c2s_1).unwrap();
    let ch_len = c2s_1.len();

    let mut rd = c2s_1.as_slice();
    server.read_tls(&mut rd).unwrap();
    server.process_new_packets().unwrap();

    // Flight 2: ServerHello + EncryptedExtensions + Certificate + CertificateVerify + Finished
    let mut s2c = Vec::with_capacity(4096);
    while server.wants_write() {
        server.write_tls(&mut s2c).unwrap();
    }
    let sf_len = s2c.len();

    let mut rd = s2c.as_slice();
    client.read_tls(&mut rd).unwrap();
    client.process_new_packets().unwrap();

    // Flight 3: Client Finished
    let mut c2s_2 = Vec::with_capacity(256);
    while client.wants_write() {
        client.write_tls(&mut c2s_2).unwrap();
    }
    let cf_len = c2s_2.len();

    let mut rd = c2s_2.as_slice();
    server.read_tls(&mut rd).unwrap();
    server.process_new_packets().unwrap();

    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());

    let elapsed_us = t0.elapsed().as_secs_f64() * 1e6;
    (ch_len, sf_len, cf_len, elapsed_us)
}

fn bench_group(
    label: &'static str,
    kx: &'static dyn SupportedKxGroup,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    iters: usize,
) -> BenchResult {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx];
    let provider = Arc::new(provider);

    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();

    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    );

    // Warmup
    let mut ch = 0;
    let mut sf = 0;
    let mut cf = 0;
    for _ in 0..20 {
        let (a, b, c, _) = run_single_handshake(&client_cfg, &server_cfg);
        ch = a;
        sf = b;
        cf = c;
    }

    let mut times = Vec::with_capacity(iters);
    for _ in 0..iters {
        let (_, _, _, us) = run_single_handshake(&client_cfg, &server_cfg);
        times.push(us);
    }
    times.sort_by(|a, b| a.total_cmp(b));
    let median_us = times[iters / 2];
    let p95_us = times[(iters * 95) / 100];

    BenchResult {
        label,
        client_hello_bytes: ch,
        server_flight_bytes: sf,
        total_wire_bytes: ch + sf + cf,
        median_us,
        p95_us,
    }
}

fn main() {
    let certified = rcgen::generate_simple_self_signed(vec!["cobalt769.org".to_string()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());

    let iters = 300;
    let groups: Vec<(&'static str, &'static dyn SupportedKxGroup)> = vec![
        ("X25519 (classical)", aws_lc_rs::kx_group::X25519),
        ("X25519MLKEM768 (NIST)", aws_lc_rs::kx_group::X25519MLKEM768),
        ("MLKEM768 (NIST pure)", aws_lc_rs::kx_group::MLKEM768),
        ("Cobalt-769 (standalone)", &COBALT769_KX),
    ];

    println!("=== Real rustls 0.23 TLS 1.3 Live Handshake Benchmark ({iters} iters) ===");
    println!(
        "{:<24} {:>11} {:>12} {:>11} {:>12} {:>10} {:>10}",
        "Key Exchange", "ClientHello", "QUIC<=1200?", "ServerFlgt", "Total Wire", "Median µs", "p95 µs"
    );
    println!("{}", "-".repeat(96));

    for (label, kx) in groups {
        let r = bench_group(label, kx, cert_der.clone(), key_der.clone_key(), iters);
        let quic_fit = if r.client_hello_bytes <= 1200 { "YES (1 pkt)" } else { "NO (2 pkts)" };
        println!(
            "{:<24} {:>9} B {:>12} {:>9} B {:>10} B {:>10.1} {:>10.1}",
            r.label,
            r.client_hello_bytes,
            quic_fit,
            r.server_flight_bytes,
            r.total_wire_bytes,
            r.median_us,
            r.p95_us
        );
    }
}
