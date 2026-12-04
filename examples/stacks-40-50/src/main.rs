use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use aes_gcm_siv::{Aes256GcmSiv, Nonce as SivNonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use cobalt769::{Ciphertext, PublicKey, SecretKey, Seed, decaps, encaps, keygen_from_seed};
use hkdf::Hkdf;
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const COBALT769_GROUP: NamedGroup = NamedGroup::Unknown(0xfe30);
#[derive(Debug)]
struct Cobalt769KxGroup;
struct Cobalt769ActiveKx { pk: PublicKey, sk: SecretKey }
impl ActiveKeyExchange for Cobalt769ActiveKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let ct = Ciphertext::try_from(peer_pub_key).map_err(|_| rustls::Error::General("bad ct".into()))?;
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

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 { out.push(len as u8); }
    else if len < 0x100 { out.push(0x81); out.push(len as u8); }
    else { out.push(0x82); out.push((len >> 8) as u8); out.push((len & 0xff) as u8); }
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    der_len(val.len(), &mut v);
    v.extend_from_slice(val);
    v
}

fn hkdf_key(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 32];
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, &mut k).unwrap();
    k
}

#[derive(Serialize, Deserialize)]
struct MatrixRoomKey { algorithm: String, room_id: String, session_key: String }

#[derive(Serialize, Deserialize)]
struct OciEncDescriptor { media_type: String, kem: String, wrapped_key_b64: String, kem_ct_b64: String }

#[derive(Serialize, Deserialize)]
struct Luks2Keyslot { ktype: String, key_size: usize, kem_ct_b64: String, wrapped_mk_b64: String }

async fn bench_fix44_tls(kx: &'static dyn SupportedKxGroup, cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> usize {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx];
    let provider = Arc::new(provider);
    let srv = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_no_client_auth().with_single_cert(vec![cert.clone()], key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let cli = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .with_root_certificates(roots).with_no_client_auth();
    let (acc, conn) = (TlsAcceptor::from(Arc::new(srv)), TlsConnector::from(Arc::new(cli)));

    let order = b"8=FIX.4.4\x019=64\x0135=D\x0149=CLIENT\x0156=EXCH\x0111=ORD769\x0155=BTCUSD\x0154=1\x0138=1\x0140=2\x0110=042\x01";
    let exec  = b"8=FIX.4.4\x019=68\x0135=8\x0149=EXCH\x0156=CLIENT\x0111=ORD769\x0139=2\x01150=F\x0155=BTCUSD\x0110=099\x01";

    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = l.local_addr().unwrap();
    let st = tokio::spawn(async move {
        if let Ok((s, _)) = l.accept().await {
            let _ = s.set_nodelay(true);
            let mut tls = acc.accept(s).await.unwrap();
            let mut rx = vec![0u8; order.len()];
            tls.read_exact(&mut rx).await.unwrap();
            assert_eq!(&rx[..], order);
            tls.write_all(exec).await.unwrap();
            let _ = tls.shutdown().await;
        }
    });

    let pl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pa: SocketAddr = pl.local_addr().unwrap();
    let tot = Arc::new(AtomicUsize::new(0));
    let tc = Arc::clone(&tot);
    let ph = tokio::spawn(async move {
        if let Ok((mut c, _)) = pl.accept().await {
            let mut s = TcpStream::connect(saddr).await.unwrap();
            let (mut cr, mut cw) = c.split();
            let (mut sr, mut sw) = s.split();
            let a = async {
                let mut b = [0u8; 16384];
                while let Ok(n) = cr.read(&mut b).await {
                    if n == 0 { break; }
                    tc.fetch_add(n, Ordering::Relaxed);
                    if sw.write_all(&b[..n]).await.is_err() { break; }
                }
                let _ = sw.shutdown().await;
            };
            let d = async {
                let mut b = [0u8; 16384];
                while let Ok(n) = sr.read(&mut b).await {
                    if n == 0 { break; }
                    tc.fetch_add(n, Ordering::Relaxed);
                    if cw.write_all(&b[..n]).await.is_err() { break; }
                }
                let _ = cw.shutdown().await;
            };
            tokio::join!(a, d);
        }
    });

    let s = TcpStream::connect(pa).await.unwrap();
    let _ = s.set_nodelay(true);
    let mut tls = conn.connect(ServerName::try_from("cobalt769.org").unwrap(), s).await.unwrap();
    tls.write_all(order).await.unwrap();
    let mut rx = vec![0u8; exec.len()];
    tls.read_exact(&mut rx).await.unwrap();
    assert_eq!(&rx[..], exec);
    let _ = tls.shutdown().await;
    drop(tls);
    let _ = st.await;
    let _ = ph.await;
    tot.load(Ordering::Relaxed)
}

#[tokio::main]
async fn main() {
    let (pk, sk) = keygen_from_seed(&Seed::generate().unwrap());
    let iv = [0x17u8; 12];
    println!("=== Real Crypto / Standard Wire Stacks #40-#50 (Live Roundtrips) ===");
    println!("{:<34} {:>10} {:>10} {:>10}", "Protocol", "Cobalt-769", "MLKEM768", "Delta");
    println!("{}", "-".repeat(78));

    // #40 Signal PQXDH Prekey Bundle (X25519 + Cobalt-769 + HKDF-SHA256 + AES-256-GCM)
    {
        let t0 = Instant::now();
        let mut wire = 0;
        let kp = snow::Builder::new("Noise_IK_25519_ChaChaPoly_BLAKE2s".parse().unwrap()).generate_keypair().unwrap();
        for _ in 0..500 {
            let (ct, ss) = encaps(&pk).unwrap();
            let mut ikm = Vec::with_capacity(64);
            ikm.extend_from_slice(&kp.public);
            ikm.extend_from_slice(ss.as_bytes());
            let key = hkdf_key(b"Signal_PQXDH_Cobalt769", &ikm, b"sk");
            let msg = Aes256Gcm::new(&key.into()).encrypt(Nonce::from_slice(&iv), b"signal-initial-msg".as_slice()).unwrap();
            wire = 32 + 32 + ct.as_bytes().len() + msg.len();
            let ss2 = decaps(&sk, &ct);
            let mut ikm2 = Vec::with_capacity(64);
            ikm2.extend_from_slice(&kp.public);
            ikm2.extend_from_slice(ss2.as_bytes());
            let key2 = hkdf_key(b"Signal_PQXDH_Cobalt769", &ikm2, b"sk");
            assert_eq!(Aes256Gcm::new(&key2.into()).decrypt(Nonce::from_slice(&iv), msg.as_slice()).unwrap(), b"signal-initial-msg");
        }
        let mk = wire + (1088 - 817);
        println!("#40 {:<30} {:>8} B {:>8} B {:>+7} B  ({:.1} us)", "Signal PQXDH Prekey Exchange", wire, mk, wire as isize - mk as isize, t0.elapsed().as_secs_f64()*1e6/500.0);
    }

    // #41 MLS RFC 9420 TreeKEM Welcome (Leaf KeyPackage + encrypted GroupSecrets)
    {
        let t0 = Instant::now();
        let mut wire = 0;
        for _ in 0..500 {
            let (ct, ss) = encaps(&pk).unwrap();
            let key = hkdf_key(b"MLS 1.0 Welcome", ss.as_bytes(), b"cobalt769");
            let secrets = Aes256Gcm::new(&key.into()).encrypt(Nonce::from_slice(&iv), &[0x33u8; 64][..]).unwrap();
            wire = 16 + ct.as_bytes().len() + secrets.len();
            let ss2 = decaps(&sk, &ct);
            let key2 = hkdf_key(b"MLS 1.0 Welcome", ss2.as_bytes(), b"cobalt769");
            assert_eq!(Aes256Gcm::new(&key2.into()).decrypt(Nonce::from_slice(&iv), secrets.as_slice()).unwrap(), &[0x33u8; 64][..]);
        }
        let mk = wire + (1088 - 817);
        println!("#41 {:<30} {:>8} B {:>8} B {:>+7} B  ({:.1} us)", "MLS RFC 9420 TreeKEM Welcome", wire, mk, wire as isize - mk as isize, t0.elapsed().as_secs_f64()*1e6/500.0);
    }

    // #42 OpenPGP v6 (RFC 9580) PKESK + SEIPD v2
    {
        let t0 = Instant::now();
        let mut wire = 0;
        for _ in 0..500 {
            let (ct, ss) = encaps(&pk).unwrap();
            let key = hkdf_key(b"OpenPGP-v6-PKESK", ss.as_bytes(), b"AES256-GCM");
            let seipd = Aes256Gcm::new(&key.into()).encrypt(Nonce::from_slice(&iv), b"openpgp-v6-literal".as_slice()).unwrap();
            // Tag 0xC1 (PKESK v6) + len + version(6) + alg + ct + Tag 0xD2 (SEIPD v2) + seipd
            let mut pkt = vec![0xc1, 0x06, 0x64];
            pkt.extend_from_slice(ct.as_bytes());
            pkt.push(0xd2);
            pkt.extend_from_slice(&seipd);
            wire = pkt.len();
            let ss2 = decaps(&sk, &Ciphertext::try_from(&pkt[3..3+817]).unwrap());
            let key2 = hkdf_key(b"OpenPGP-v6-PKESK", ss2.as_bytes(), b"AES256-GCM");
            assert_eq!(Aes256Gcm::new(&key2.into()).decrypt(Nonce::from_slice(&iv), &pkt[3+817+1..]).unwrap(), b"openpgp-v6-literal");
        }
        let mk = wire + (1088 - 817);
        println!("#42 {:<30} {:>8} B {:>8} B {:>+7} B  ({:.1} us)", "OpenPGP v6 PKESK+SEIPD (9580)", wire, mk, wire as isize - mk as isize, t0.elapsed().as_secs_f64()*1e6/500.0);
    }

    // #43 S/MIME CMS AuthEnvelopedData (RFC 5083 ASN.1 DER)
    {
        let t0 = Instant::now();
        let mut wire = 0;
        for _ in 0..500 {
            let (ct, ss) = encaps(&pk).unwrap();
            let enc = Aes256Gcm::new(ss.as_bytes().into()).encrypt(Nonce::from_slice(&iv), b"Subject: PQC\r\n\r\nhello".as_slice()).unwrap();
            let mut inner = Vec::new();
            inner.extend_from_slice(&der_tlv(0x02, &[0x00])); // version 0
            inner.extend_from_slice(&der_tlv(0x04, ct.as_bytes())); // KEM ct OCTET STRING
            inner.extend_from_slice(&der_tlv(0x04, &enc)); // encryptedContent
            let der = der_tlv(0x30, &inner);
            wire = der.len();
            let ss2 = decaps(&sk, &ct);
            assert_eq!(Aes256Gcm::new(ss2.as_bytes().into()).decrypt(Nonce::from_slice(&iv), enc.as_slice()).unwrap(), b"Subject: PQC\r\n\r\nhello");
        }
        let mk = wire + (1088 - 817);
        println!("#43 {:<30} {:>8} B {:>8} B {:>+7} B  ({:.1} us)", "S/MIME CMS AuthEnv (DER 5083)", wire, mk, wire as isize - mk as isize, t0.elapsed().as_secs_f64()*1e6/500.0);
    }

    // #44 KMS Envelope DEK Wrap (AES-256-GCM-SIV)
    {
        let t0 = Instant::now();
        let mut wire = 0;
        for _ in 0..500 {
            let dek = [0x77u8; 32];
            let (ct, ss) = encaps(&pk).unwrap();
            let wdek = Aes256GcmSiv::new(ss.as_bytes().into()).encrypt(SivNonce::from_slice(&iv), dek.as_slice()).unwrap();
            wire = ct.as_bytes().len() + wdek.len();
            let ss2 = decaps(&sk, &ct);
            assert_eq!(Aes256GcmSiv::new(ss2.as_bytes().into()).decrypt(SivNonce::from_slice(&iv), wdek.as_slice()).unwrap(), dek);
        }
        let mk = wire + (1088 - 817);
        println!("#44 {:<30} {:>8} B {:>8} B {:>+7} B  ({:.1} us)", "KMS Envelope DEK Wrap (GCM-SIV)", wire, mk, wire as isize - mk as isize, t0.elapsed().as_secs_f64()*1e6/500.0);
    }

    // #45 Multi-Recipient Broadcast Envelope (4 recipients sharing 1 DEK)
    {
        let keys: Vec<_> = (0..4).map(|_| keygen_from_seed(&Seed::generate().unwrap())).collect();
        let t0 = Instant::now();
        let mut wire = 0;
        for _ in 0..200 {
            let dek = [0x88u8; 32];
            let mut hdr_b = 0;
            for (rpk, rsk) in &keys {
                let (ct, ss) = encaps(rpk).unwrap();
                let wdek = Aes256GcmSiv::new(ss.as_bytes().into()).encrypt(SivNonce::from_slice(&iv), dek.as_slice()).unwrap();
                hdr_b += ct.as_bytes().len() + wdek.len();
                let ss2 = decaps(rsk, &ct);
                assert_eq!(Aes256GcmSiv::new(ss2.as_bytes().into()).decrypt(SivNonce::from_slice(&iv), wdek.as_slice()).unwrap(), dek);
            }
            wire = hdr_b;
        }
        let mk = wire + 4 * (1088 - 817);
        println!("#45 {:<30} {:>8} B {:>8} B {:>+7} B  ({:.1} us)", "Multi-Recipient Broadcast (4x)", wire, mk, wire as isize - mk as isize, t0.elapsed().as_secs_f64()*1e6/200.0);
    }

    // #46 COBALT2\0 Streaming File Envelope (8B magic + 817B CT + 12B nonce + chunk tags)
    {
        let t0 = Instant::now();
        let mut hdr = 0;
        let chunk = vec![0x55u8; 4096];
        for _ in 0..200 {
            let (ct, ss) = encaps(&pk).unwrap();
            let mut header = Vec::with_capacity(837);
            header.extend_from_slice(b"COBALT2\0");
            header.extend_from_slice(ct.as_bytes());
            header.extend_from_slice(&iv);
            hdr = header.len();
            let aead = Aes256GcmSiv::new(ss.as_bytes().into());
            let mut aad = header.clone();
            aad.extend_from_slice(&0u64.to_be_bytes());
            aad.push(1);
            let enc = aead.encrypt(SivNonce::from_slice(&iv), Payload { msg: &chunk, aad: &aad }).unwrap();
            let ss2 = decaps(&sk, &ct);
            assert_eq!(Aes256GcmSiv::new(ss2.as_bytes().into()).decrypt(SivNonce::from_slice(&iv), Payload { msg: &enc, aad: &aad }).unwrap(), chunk);
        }
        let mk = hdr + (1088 - 817);
        println!("#46 {:<30} {:>8} B {:>8} B {:>+7} B  ({:.1} us)", "COBALT2\\0 Streaming Header", hdr, mk, hdr as isize - mk as isize, t0.elapsed().as_secs_f64()*1e6/200.0);
    }

    // #47 Matrix Megolm PQ Room-Key Share (JSON + base64)
    {
        let t0 = Instant::now();
        let mut wire = 0;
        for _ in 0..500 {
            let (ct, ss) = encaps(&pk).unwrap();
            let payload = serde_json::to_vec(&MatrixRoomKey {
                algorithm: "m.megolm.v1.aes-sha2".into(),
                room_id: "!cobalt769:chony.si".into(),
                session_key: STANDARD.encode([0x11u8; 32]),
            }).unwrap();
            let enc = Aes256Gcm::new(ss.as_bytes().into()).encrypt(Nonce::from_slice(&iv), payload.as_slice()).unwrap();
            wire = STANDARD.encode(ct.as_bytes()).len() + STANDARD.encode(&enc).len() + 32;
            let ss2 = decaps(&sk, &ct);
            assert_eq!(Aes256Gcm::new(ss2.as_bytes().into()).decrypt(Nonce::from_slice(&iv), enc.as_slice()).unwrap(), payload);
        }
        let mk = wire + (1452 - 1092);
        println!("#47 {:<30} {:>8} B {:>8} B {:>+7} B  ({:.1} us)", "Matrix Megolm Room-Key Share", wire, mk, wire as isize - mk as isize, t0.elapsed().as_secs_f64()*1e6/500.0);
    }

    // #48 OCI Container Layer Encryption (ocicrypt JSON descriptor)
    {
        let t0 = Instant::now();
        let mut wire = 0;
        for _ in 0..500 {
            let (ct, ss) = encaps(&pk).unwrap();
            let wdek = Aes256Gcm::new(ss.as_bytes().into()).encrypt(Nonce::from_slice(&iv), &[0x22u8; 32][..]).unwrap();
            let desc = serde_json::to_vec(&OciEncDescriptor {
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip+encrypted".into(),
                kem: "cobalt769".into(),
                wrapped_key_b64: STANDARD.encode(&wdek),
                kem_ct_b64: STANDARD.encode(ct.as_bytes()),
            }).unwrap();
            wire = desc.len();
            let parsed: OciEncDescriptor = serde_json::from_slice(&desc).unwrap();
            let ct_raw = STANDARD.decode(&parsed.kem_ct_b64).unwrap();
            let ss2 = decaps(&sk, &Ciphertext::try_from(ct_raw.as_slice()).unwrap());
            let w_raw = STANDARD.decode(&parsed.wrapped_key_b64).unwrap();
            assert_eq!(Aes256Gcm::new(ss2.as_bytes().into()).decrypt(Nonce::from_slice(&iv), w_raw.as_slice()).unwrap(), &[0x22u8; 32][..]);
        }
        let mk = wire + (1452 - 1092);
        println!("#48 {:<30} {:>8} B {:>8} B {:>+7} B  ({:.1} us)", "OCI Container Enc Descriptor", wire, mk, wire as isize - mk as isize, t0.elapsed().as_secs_f64()*1e6/500.0);
    }

    // #49 LUKS2 Disk Keyslot Metadata (512-bit XTS volume key wrap)
    {
        let t0 = Instant::now();
        let mut wire = 0;
        for _ in 0..500 {
            let (ct, ss) = encaps(&pk).unwrap();
            let wmk = Aes256GcmSiv::new(ss.as_bytes().into()).encrypt(SivNonce::from_slice(&iv), &[0x99u8; 64][..]).unwrap();
            let slot = serde_json::to_vec(&Luks2Keyslot {
                ktype: "cobalt769-kem".into(),
                key_size: 64,
                kem_ct_b64: STANDARD.encode(ct.as_bytes()),
                wrapped_mk_b64: STANDARD.encode(&wmk),
            }).unwrap();
            wire = slot.len();
            let parsed: Luks2Keyslot = serde_json::from_slice(&slot).unwrap();
            let ct_raw = STANDARD.decode(&parsed.kem_ct_b64).unwrap();
            let ss2 = decaps(&sk, &Ciphertext::try_from(ct_raw.as_slice()).unwrap());
            let mk_raw = STANDARD.decode(&parsed.wrapped_mk_b64).unwrap();
            assert_eq!(Aes256GcmSiv::new(ss2.as_bytes().into()).decrypt(SivNonce::from_slice(&iv), mk_raw.as_slice()).unwrap(), &[0x99u8; 64][..]);
        }
        let mk = wire + (1452 - 1092);
        println!("#49 {:<30} {:>8} B {:>8} B {:>+7} B  ({:.1} us)", "LUKS2 Disk Keyslot (512b XTS)", wire, mk, wire as isize - mk as isize, t0.elapsed().as_secs_f64()*1e6/500.0);
    }

    // #50 FIX 4.4 Financial Order/Execution over live TLS 1.3 TCP
    let certified = rcgen::generate_simple_self_signed(vec!["cobalt769.org".to_string()]).unwrap();
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    let c = bench_fix44_tls(&COBALT769_KX, cert.clone(), key.clone_key()).await;
    let m = bench_fix44_tls(aws_lc_rs::kx_group::MLKEM768, cert.clone(), key.clone_key()).await;
    let h = bench_fix44_tls(aws_lc_rs::kx_group::X25519MLKEM768, cert, key).await;
    println!("#50 {:<30} {:>8} B {:>8} B {:>+7} B  (hybrid {} B)", "FIX 4.4 Financial TLS (TCP)", c, m, c as isize - m as isize, h);
}
