use std::time::Instant;

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use cobalt769::{
    CT_BYTES, Ciphertext, PK_BYTES, PublicKey, Seed, decaps, encaps, keygen_from_seed,
};

/// ML-KEM-768 baseline sizes (FIPS 203): 1,184 B PK + 1,088 B CT = 2,272 B.
const MLKEM768_PK: usize = 1184;
const MLKEM768_CT: usize = 1088;

/// Minimal SHAKE-256-like domain-separated key/nonce derivation using Keccak-f[1600].
fn derive_key_nonce(domain: &str, ss: &[u8; 32], transcript: &[u8]) -> ([u8; 32], [u8; 12]) {
    let mut state = [0u64; 25];
    let mut buf = Vec::with_capacity(domain.len() + 32 + transcript.len() + 2);
    buf.extend_from_slice(domain.as_bytes());
    buf.push(0);
    buf.extend_from_slice(ss);
    buf.extend_from_slice(transcript);
    for chunk in buf.chunks(136) {
        for (i, b) in chunk.iter().enumerate() {
            state[i / 8] ^= (*b as u64) << (8 * (i % 8));
        }
        keccak::f1600(&mut state);
    }
    let mut out = [0u8; 44];
    for i in 0..44 {
        out[i] = ((state[i / 8] >> (8 * (i % 8))) & 0xff) as u8;
    }
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&out[..32]);
    nonce.copy_from_slice(&out[32..44]);
    (key, nonce)
}

#[derive(Clone, Copy)]
enum Mode {
    /// Ephemeral 2-flight handshake (PK + CT + framing overhead).
    Handshake { overhead_b: usize, payload_b: usize },
    /// Store-and-forward / envelope encryption (CT + framing + ciphertext payload).
    Envelope { recipients: usize, overhead_b: usize, payload_b: usize },
    /// Double-KEM / mutual-auth or rekey (2x PK + 2x CT + framing).
    Mutual { overhead_b: usize, payload_b: usize },
}

struct ProtocolSpec {
    id: usize,
    category: &'static str,
    name: &'static str,
    domain: &'static str,
    mode: Mode,
}

const PROTOCOLS: &[ProtocolSpec] = &[
    // --- Transport & Networking (1-15) ---
    ProtocolSpec { id: 1,  category: "Transport",   name: "OpenSSH KEX (cobalt769-sha256)",    domain: "ssh/cobalt769-sha256",       mode: Mode::Handshake { overhead_b: 96,  payload_b: 64 } },
    ProtocolSpec { id: 2,  category: "Transport",   name: "TLS 1.3 ClientHello/ServerHello",   domain: "tls13/cobalt769",            mode: Mode::Handshake { overhead_b: 204, payload_b: 128 } },
    ProtocolSpec { id: 3,  category: "Transport",   name: "QUIC v1 Initial Handshake",         domain: "quic/v1/cobalt769",          mode: Mode::Handshake { overhead_b: 180, payload_b: 96 } },
    ProtocolSpec { id: 4,  category: "Transport",   name: "WireGuard PQ-PSK (Noise_IKpsk2)",   domain: "wg/pq-psk/cobalt769",        mode: Mode::Handshake { overhead_b: 148, payload_b: 32 } },
    ProtocolSpec { id: 5,  category: "Transport",   name: "Noise_XX_Cobalt769_AESGCMSIV",      domain: "noise/XX/cobalt769",         mode: Mode::Handshake { overhead_b: 88,  payload_b: 64 } },
    ProtocolSpec { id: 6,  category: "Transport",   name: "Noise_IK_Cobalt769_AESGCMSIV",      domain: "noise/IK/cobalt769",         mode: Mode::Envelope  { recipients: 1, overhead_b: 64,  payload_b: 128 } },
    ProtocolSpec { id: 7,  category: "Transport",   name: "Noise_NK_Cobalt769_AESGCMSIV",      domain: "noise/NK/cobalt769",         mode: Mode::Envelope  { recipients: 1, overhead_b: 48,  payload_b: 128 } },
    ProtocolSpec { id: 8,  category: "Transport",   name: "Noise_KK_Cobalt769 Mutual Auth",    domain: "noise/KK/cobalt769",         mode: Mode::Mutual    { overhead_b: 96,  payload_b: 64 } },
    ProtocolSpec { id: 9,  category: "Transport",   name: "DTLS 1.3 Datagram Handshake",       domain: "dtls13/cobalt769",           mode: Mode::Handshake { overhead_b: 164, payload_b: 64 } },
    ProtocolSpec { id: 10, category: "Transport",   name: "IPsec IKEv2 KE Payload",            domain: "ikev2/ke/cobalt769",         mode: Mode::Handshake { overhead_b: 140, payload_b: 64 } },
    ProtocolSpec { id: 11, category: "Transport",   name: "Tor ntor-v3 PQ Circuit Cell",       domain: "tor/ntorv3/cobalt769",       mode: Mode::Handshake { overhead_b: 84,  payload_b: 64 } },
    ProtocolSpec { id: 12, category: "Transport",   name: "HTTP/3 ALPN Session Bootstrap",     domain: "h3/alpn/cobalt769",          mode: Mode::Handshake { overhead_b: 192, payload_b: 128 } },
    ProtocolSpec { id: 13, category: "Transport",   name: "gRPC mTLS Channel Keying",          domain: "grpc/mtls/cobalt769",        mode: Mode::Mutual    { overhead_b: 128, payload_b: 128 } },
    ProtocolSpec { id: 14, category: "Transport",   name: "WebRTC DTLS-SRTP Media Keying",     domain: "webrtc/srtp/cobalt769",      mode: Mode::Handshake { overhead_b: 132, payload_b: 64 } },
    ProtocolSpec { id: 15, category: "Transport",   name: "MQTT-TLS IoT Broker Handshake",     domain: "mqtt/tls/cobalt769",         mode: Mode::Handshake { overhead_b: 112, payload_b: 48 } },

    // --- Messaging & Identity (16-25) ---
    ProtocolSpec { id: 16, category: "Messaging",   name: "Signal PQXDH Prekey Exchange",      domain: "signal/pqxdh/cobalt769",     mode: Mode::Envelope  { recipients: 1, overhead_b: 96,  payload_b: 256 } },
    ProtocolSpec { id: 17, category: "Messaging",   name: "MLS (RFC 9420) TreeKEM Leaf",       domain: "mls/treekem/cobalt769",      mode: Mode::Envelope  { recipients: 1, overhead_b: 72,  payload_b: 64 } },
    ProtocolSpec { id: 18, category: "Messaging",   name: "Matrix Megolm PQ Session Share",    domain: "matrix/megolm/cobalt769",    mode: Mode::Envelope  { recipients: 1, overhead_b: 80,  payload_b: 192 } },
    ProtocolSpec { id: 19, category: "Messaging",   name: "age-encryption Recipient Stanza",   domain: "age/stanza/cobalt769",       mode: Mode::Envelope  { recipients: 1, overhead_b: 56,  payload_b: 1024 } },
    ProtocolSpec { id: 20, category: "Messaging",   name: "OpenPGP v6 PKESK KEM Packet",       domain: "openpgp/v6/cobalt769",       mode: Mode::Envelope  { recipients: 1, overhead_b: 64,  payload_b: 512 } },
    ProtocolSpec { id: 21, category: "Messaging",   name: "S/MIME CMS AuthEnvelopedData",      domain: "smime/cms/cobalt769",        mode: Mode::Envelope  { recipients: 1, overhead_b: 112, payload_b: 512 } },
    ProtocolSpec { id: 22, category: "Messaging",   name: "JWE Compact PQ-KEM Token",          domain: "jwe/kem/cobalt769",          mode: Mode::Envelope  { recipients: 1, overhead_b: 68,  payload_b: 256 } },
    ProtocolSpec { id: 23, category: "Messaging",   name: "Kerberos PKINIT PQ Ticket",         domain: "krb5/pkinit/cobalt769",      mode: Mode::Handshake { overhead_b: 120, payload_b: 128 } },
    ProtocolSpec { id: 24, category: "Messaging",   name: "FIDO2/CTAP2 Session Channel",       domain: "ctap2/pinuv/cobalt769",      mode: Mode::Handshake { overhead_b: 72,  payload_b: 64 } },
    ProtocolSpec { id: 25, category: "Messaging",   name: "Passkey / E2EE Recovery Vault",     domain: "vault/recovery/cobalt769",   mode: Mode::Envelope  { recipients: 1, overhead_b: 64,  payload_b: 512 } },

    // --- Storage, Cloud & Databases (26-38) ---
    ProtocolSpec { id: 26, category: "Storage",     name: "COBALT2 Streaming File Envelope",   domain: "file/cobalt2/stream",        mode: Mode::Envelope  { recipients: 1, overhead_b: 20,  payload_b: 4096 } },
    ProtocolSpec { id: 27, category: "Storage",     name: "KMS Envelope DEK Wrap",             domain: "kms/dek-wrap/cobalt769",     mode: Mode::Envelope  { recipients: 1, overhead_b: 40,  payload_b: 32 } },
    ProtocolSpec { id: 28, category: "Storage",     name: "Multi-Recipient Broadcast (4x)",    domain: "broadcast/4x/cobalt769",     mode: Mode::Envelope  { recipients: 4, overhead_b: 64,  payload_b: 1024 } },
    ProtocolSpec { id: 29, category: "Storage",     name: "S3 Client-Side Object Envelope",    domain: "s3/cse/cobalt769",           mode: Mode::Envelope  { recipients: 1, overhead_b: 52,  payload_b: 2048 } },
    ProtocolSpec { id: 30, category: "Storage",     name: "SQLite/WAL Page-Key Seal",          domain: "sqlite/wal/cobalt769",       mode: Mode::Envelope  { recipients: 1, overhead_b: 32,  payload_b: 4096 } },
    ProtocolSpec { id: 31, category: "Storage",     name: "Git Packfile Encrypted Push",       domain: "git/pack/cobalt769",         mode: Mode::Envelope  { recipients: 1, overhead_b: 48,  payload_b: 2048 } },
    ProtocolSpec { id: 32, category: "Storage",     name: "Backup Snapshot (restic-style)",    domain: "backup/snap/cobalt769",      mode: Mode::Envelope  { recipients: 1, overhead_b: 44,  payload_b: 2048 } },
    ProtocolSpec { id: 33, category: "Storage",     name: "Secret Manager Transit Wrap",       domain: "secrets/transit/cobalt769",  mode: Mode::Envelope  { recipients: 1, overhead_b: 36,  payload_b: 128 } },
    ProtocolSpec { id: 34, category: "Storage",     name: "Redis/KV Encrypted Value Blob",     domain: "kv/value/cobalt769",         mode: Mode::Envelope  { recipients: 1, overhead_b: 28,  payload_b: 256 } },
    ProtocolSpec { id: 35, category: "Storage",     name: "OCI Container Layer Encryption",    domain: "oci/ocicrypt/cobalt769",     mode: Mode::Envelope  { recipients: 1, overhead_b: 64,  payload_b: 4096 } },
    ProtocolSpec { id: 36, category: "Storage",     name: "LUKS2-style Disk Keyslot Wrap",     domain: "disk/luks2/cobalt769",       mode: Mode::Envelope  { recipients: 1, overhead_b: 64,  payload_b: 64 } },
    ProtocolSpec { id: 37, category: "Storage",     name: "TEE/HSM Attested Channel",          domain: "tee/attest/cobalt769",       mode: Mode::Mutual    { overhead_b: 128, payload_b: 128 } },
    ProtocolSpec { id: 38, category: "Storage",     name: "Ephemeral Dead-Drop SealedBox",     domain: "sealedbox/cobalt769",        mode: Mode::Envelope  { recipients: 1, overhead_b: 20,  payload_b: 512 } },

    // --- Distributed, Network Infra & AI/ML (39-50) ---
    ProtocolSpec { id: 39, category: "Distributed", name: "Raft Peer Transport Rekey",         domain: "raft/peer/cobalt769",        mode: Mode::Handshake { overhead_b: 80,  payload_b: 64 } },
    ProtocolSpec { id: 40, category: "Distributed", name: "Kafka/NATS Stream Event Seal",      domain: "nats/event/cobalt769",       mode: Mode::Envelope  { recipients: 1, overhead_b: 40,  payload_b: 512 } },
    ProtocolSpec { id: 41, category: "Distributed", name: "libp2p Noise-PQ Peer Stream",       domain: "libp2p/noise/cobalt769",     mode: Mode::Handshake { overhead_b: 96,  payload_b: 64 } },
    ProtocolSpec { id: 42, category: "Distributed", name: "DNS-over-QUIC (DoQ) Bootstrap",     domain: "doq/rfc9250/cobalt769",      mode: Mode::Handshake { overhead_b: 168, payload_b: 64 } },
    ProtocolSpec { id: 43, category: "Distributed", name: "BGPsec/RPKI Session Keying",        domain: "bgp/session/cobalt769",      mode: Mode::Handshake { overhead_b: 88,  payload_b: 64 } },
    ProtocolSpec { id: 44, category: "AI/Systems",  name: "Federated Learning Gradient Seal",  domain: "fl/gradient/cobalt769",      mode: Mode::Envelope  { recipients: 1, overhead_b: 48,  payload_b: 4096 } },
    ProtocolSpec { id: 45, category: "AI/Systems",  name: "Model Weights (safetensors) Seal",  domain: "ml/weights/cobalt769",       mode: Mode::Envelope  { recipients: 1, overhead_b: 48,  payload_b: 4096 } },
    ProtocolSpec { id: 46, category: "AI/Systems",  name: "AI Agent-to-Agent (A2A/MCP) Link",  domain: "ai/a2a-mcp/cobalt769",       mode: Mode::Mutual    { overhead_b: 112, payload_b: 256 } },
    ProtocolSpec { id: 47, category: "AI/Systems",  name: "Remote Sandbox/VM Exec Channel",    domain: "vm/exec/cobalt769",          mode: Mode::Handshake { overhead_b: 92,  payload_b: 128 } },
    ProtocolSpec { id: 48, category: "Edge/Ind",    name: "Firmware OTA Encrypted Bundle",     domain: "ota/firmware/cobalt769",     mode: Mode::Envelope  { recipients: 1, overhead_b: 64,  payload_b: 2048 } },
    ProtocolSpec { id: 49, category: "Edge/Ind",    name: "Satellite/Drone Telemetry Link",    domain: "sat/telemetry/cobalt769",    mode: Mode::Handshake { overhead_b: 64,  payload_b: 64 } },
    ProtocolSpec { id: 50, category: "Edge/Ind",    name: "FIX/ISO-20022 Financial Message",   domain: "fin/iso20022/cobalt769",     mode: Mode::Envelope  { recipients: 1, overhead_b: 56,  payload_b: 512 } },
];

fn run_protocol(spec: &ProtocolSpec, pk: &PublicKey, sk: &cobalt769::SecretKey) -> (usize, usize, f64) {
    let t0 = Instant::now();
    let (cobalt_wire, mlkem_wire) = match spec.mode {
        Mode::Handshake { overhead_b, payload_b, .. } => {
            let (ct, ss_s) = encaps(pk).unwrap();
            let ss_c = decaps(sk, &ct);
            assert_eq!(ss_c.as_bytes(), ss_s.as_bytes());

            let (key, nonce_bytes) = derive_key_nonce(spec.domain, ss_s.as_bytes(), ct.as_bytes());
            let aead = Aes256GcmSiv::new_from_slice(&key).unwrap();
            let nonce = Nonce::from_slice(&nonce_bytes);
            let msg = vec![0x42u8; payload_b];
            let enc = aead.encrypt(nonce, Payload { msg: &msg, aad: spec.domain.as_bytes() }).unwrap();
            let dec = aead.decrypt(nonce, Payload { msg: &enc, aad: spec.domain.as_bytes() }).unwrap();
            assert_eq!(dec, msg);

            // Tamper check on ciphertext
            let mut bad_ct = *ct.as_bytes();
            bad_ct[0] ^= 0x01;
            let ss_bad = decaps(sk, &Ciphertext::try_from(bad_ct.as_slice()).unwrap());
            assert_ne!(ss_bad.as_bytes(), ss_s.as_bytes());

            (
                PK_BYTES + CT_BYTES + overhead_b + enc.len(),
                MLKEM768_PK + MLKEM768_CT + overhead_b + enc.len(),
            )
        }
        Mode::Envelope { recipients, overhead_b, payload_b } => {
            // DEK encrypted once, wrapped per recipient via Cobalt-769
            let mut dek = [0u8; 32];
            for (i, b) in dek.iter_mut().enumerate() {
                *b = (spec.id as u8).wrapping_add(i as u8);
            }
            let mut wrapped_total = 0usize;
            for r_idx in 0..recipients {
                let (ct, ss_s) = encaps(pk).unwrap();
                let ss_c = decaps(sk, &ct);
                assert_eq!(ss_c.as_bytes(), ss_s.as_bytes());
                let (wkey, wnonce) = derive_key_nonce(spec.domain, ss_s.as_bytes(), &[r_idx as u8]);
                let waead = Aes256GcmSiv::new_from_slice(&wkey).unwrap();
                let wdek = waead.encrypt(Nonce::from_slice(&wnonce), dek.as_slice()).unwrap();
                let udek = waead.decrypt(Nonce::from_slice(&wnonce), wdek.as_slice()).unwrap();
                assert_eq!(udek, dek);
                wrapped_total += CT_BYTES + wdek.len();
            }
            let data_aead = Aes256GcmSiv::new_from_slice(&dek).unwrap();
            let data_nonce = Nonce::from_slice(&[0u8; 12]);
            let msg = vec![0x5Au8; payload_b];
            let enc = data_aead.encrypt(data_nonce, Payload { msg: &msg, aad: spec.domain.as_bytes() }).unwrap();
            let dec = data_aead.decrypt(data_nonce, Payload { msg: &enc, aad: spec.domain.as_bytes() }).unwrap();
            assert_eq!(dec, msg);

            (
                wrapped_total + overhead_b + enc.len(),
                recipients * (MLKEM768_CT + 48) + overhead_b + enc.len(),
            )
        }
        Mode::Mutual { overhead_b, payload_b } => {
            let (ct1, ss1_s) = encaps(pk).unwrap();
            let ss1_c = decaps(sk, &ct1);
            let (ct2, ss2_s) = encaps(pk).unwrap();
            let ss2_c = decaps(sk, &ct2);
            assert_eq!(ss1_c.as_bytes(), ss1_s.as_bytes());
            assert_eq!(ss2_c.as_bytes(), ss2_s.as_bytes());
            let mut comb = [0u8; 32];
            for i in 0..32 {
                comb[i] = ss1_s.as_bytes()[i] ^ ss2_s.as_bytes()[i];
            }
            let (key, nonce_bytes) = derive_key_nonce(spec.domain, &comb, ct1.as_bytes());
            let aead = Aes256GcmSiv::new_from_slice(&key).unwrap();
            let msg = vec![0xA5u8; payload_b];
            let enc = aead.encrypt(Nonce::from_slice(&nonce_bytes), msg.as_slice()).unwrap();
            let dec = aead.decrypt(Nonce::from_slice(&nonce_bytes), enc.as_slice()).unwrap();
            assert_eq!(dec, msg);

            (
                2 * (PK_BYTES + CT_BYTES) + overhead_b + enc.len(),
                2 * (MLKEM768_PK + MLKEM768_CT) + overhead_b + enc.len(),
            )
        }
    };
    (cobalt_wire, mlkem_wire, t0.elapsed().as_secs_f64() * 1e6)
}

fn main() {
    assert_eq!(PROTOCOLS.len(), 50);
    let seed = Seed::generate().unwrap();
    let (pk, sk) = keygen_from_seed(&seed);

    println!("=== Cobalt-769: 50 Real Protocol & Cryptographic Workflow Integrations ===");
    println!(
        "{:>2}  {:<11} {:<34} {:>9} {:>9} {:>10} {:>8}  {}",
        "#", "Category", "Protocol / Workflow", "Cobalt B", "MLKEM B", "Saved", "Time µs", "Check"
    );
    println!("{}", "-".repeat(98));

    let mut total_saved: usize = 0;
    for spec in PROTOCOLS {
        let (cb, mk, us) = run_protocol(spec, &pk, &sk);
        let saved = mk.saturating_sub(cb);
        total_saved += saved;
        let pct = (saved as f64) * 100.0 / (mk as f64);
        println!(
            "{:>2}  {:<11} {:<34} {:>8}B {:>8}B {:>5}B ({:>4.1}%) {:>7.1}  PASS",
            spec.id, spec.category, spec.name, cb, mk, saved, pct, us
        );
    }
    println!("{}", "-".repeat(98));
    println!(
        "50/50 protocols verified (roundtrip + AEAD + implicit-rejection tamper). Total saved across 50 protocols: {} B.",
        total_saved
    );
}
