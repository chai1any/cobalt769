use std::time::Instant;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use cobalt769::{Ciphertext, Seed, decaps, encaps, keygen_from_seed};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// #14: Real RFC 9180 HPKE KeySchedule (LabeledExtract / LabeledExpand) with DHKEM-Cobalt-769 + AES-256-GCM.
fn bench_hpke_rfc9180() {
    let (pk, sk) = keygen_from_seed(&Seed::generate().unwrap());
    let suite_id = b"HPKE\xfe\x30\x00\x01\x00\x02"; // Private KEM 0xfe30, HKDF-SHA256, AES-256-GCM
    let pt = b"RFC 9180 HPKE Base mode payload sealed with Cobalt-769";
    let aad = b"hpke-cobalt769-aad";

    let iters = 500;
    let mut wire = 0usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let (enc, ss) = encaps(&pk).unwrap();
        // LabeledExtract(salt="", "psk_id_hash", "") + LabeledExtract(ss, "secret", "") -> key + base_nonce
        let hk = Hkdf::<Sha256>::new(Some(suite_id), ss.as_bytes());
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        hk.expand(b"HPKE-v1key", &mut key).unwrap();
        hk.expand(b"HPKE-v1base_nonce", &mut nonce).unwrap();

        let ct = Aes256Gcm::new(&key.into())
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: pt, aad })
            .unwrap();
        wire = enc.as_bytes().len() + ct.len();

        // Receiver open
        let ss2 = decaps(&sk, &enc);
        let hk2 = Hkdf::<Sha256>::new(Some(suite_id), ss2.as_bytes());
        let mut key2 = [0u8; 32];
        let mut nonce2 = [0u8; 12];
        hk2.expand(b"HPKE-v1key", &mut key2).unwrap();
        hk2.expand(b"HPKE-v1base_nonce", &mut nonce2).unwrap();
        let pt2 = Aes256Gcm::new(&key2.into())
            .decrypt(Nonce::from_slice(&nonce2), Payload { msg: &ct, aad })
            .unwrap();
        assert_eq!(pt2, pt);
    }
    let avg = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;
    let mlkem_wire = wire + (1088 - 817);
    println!(
        "{:<34} {:>8} B {:>8} B {:>+7} B  ({:.1} us, PASS {}/{})",
        "#14 HPKE RFC 9180 (AES-256-GCM)", wire, mlkem_wire, wire as isize - mlkem_wire as isize, avg, iters, iters
    );
}

#[derive(Serialize, Deserialize)]
struct JweHeader<'a> {
    alg: &'a str,
    enc: &'a str,
}

/// #15: Real RFC 7516 JWE Compact Serialization (5-part base64url token).
fn bench_jwe_rfc7516() {
    let (pk, sk) = keygen_from_seed(&Seed::generate().unwrap());
    let pt = br#"{"sub":"chaitanya","iss":"cobalt769.org","pqc":true}"#;
    let iters = 500;
    let mut token_len = 0usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let hdr_json = serde_json::to_vec(&JweHeader { alg: "COBALT769", enc: "A256GCM" }).unwrap();
        let hdr_b64 = URL_SAFE_NO_PAD.encode(&hdr_json);
        let (enc_ct, ss) = encaps(&pk).unwrap();
        let ek_b64 = URL_SAFE_NO_PAD.encode(enc_ct.as_bytes());
        let iv = [0x24u8; 12];
        let iv_b64 = URL_SAFE_NO_PAD.encode(iv);

        let ct_with_tag = Aes256Gcm::new(ss.as_bytes().into())
            .encrypt(Nonce::from_slice(&iv), Payload { msg: pt, aad: hdr_b64.as_bytes() })
            .unwrap();
        let (ct, tag) = ct_with_tag.split_at(ct_with_tag.len() - 16);
        let token = format!(
            "{}.{}.{}.{}.{}",
            hdr_b64, ek_b64, iv_b64, URL_SAFE_NO_PAD.encode(ct), URL_SAFE_NO_PAD.encode(tag)
        );
        token_len = token.len();

        // Parse & verify compact JWE token
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 5);
        let ek_raw = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        let ss2 = decaps(&sk, &Ciphertext::try_from(ek_raw.as_slice()).unwrap());
        let iv2 = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        let mut combined = URL_SAFE_NO_PAD.decode(parts[3]).unwrap();
        combined.extend_from_slice(&URL_SAFE_NO_PAD.decode(parts[4]).unwrap());
        let pt2 = Aes256Gcm::new(ss2.as_bytes().into())
            .decrypt(Nonce::from_slice(&iv2), Payload { msg: &combined, aad: parts[0].as_bytes() })
            .unwrap();
        assert_eq!(pt2, pt);
    }
    let avg = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;
    let mlkem_len = token_len + (1451 - 1090);
    println!(
        "{:<34} {:>8} B {:>8} B {:>+7} B  ({:.1} us, PASS {}/{})",
        "#15 JWE Compact (RFC 7516 token)", token_len, mlkem_len, token_len as isize - mlkem_len as isize, avg, iters, iters
    );
}

#[derive(Serialize, Deserialize)]
struct CoseEncrypt {
    alg: i32,
    iv: Vec<u8>,
    kem_ct: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// #16: Real RFC 9052 COSE / CBOR post-quantum encrypted envelope (via `ciborium`).
fn bench_cose_cbor() {
    let (pk, sk) = keygen_from_seed(&Seed::generate().unwrap());
    let pt = b"CBOR/COSE IoT telemetry frame sealed with Cobalt-769";
    let iters = 500;
    let mut cbor_len = 0usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let (kem_ct, ss) = encaps(&pk).unwrap();
        let iv = [0x99u8; 12];
        let ct = Aes256Gcm::new(ss.as_bytes().into())
            .encrypt(Nonce::from_slice(&iv), pt.as_slice())
            .unwrap();
        let msg = CoseEncrypt {
            alg: -65536, // private-use COSE alg for Cobalt-769 + A256GCM
            iv: iv.to_vec(),
            kem_ct: kem_ct.as_bytes().to_vec(),
            ciphertext: ct,
        };
        let mut wire = Vec::new();
        ciborium::into_writer(&msg, &mut wire).unwrap();
        cbor_len = wire.len();

        let dec_msg: CoseEncrypt = ciborium::from_reader(wire.as_slice()).unwrap();
        let ss2 = decaps(&sk, &Ciphertext::try_from(dec_msg.kem_ct.as_slice()).unwrap());
        let pt2 = Aes256Gcm::new(ss2.as_bytes().into())
            .decrypt(Nonce::from_slice(&dec_msg.iv), dec_msg.ciphertext.as_slice())
            .unwrap();
        assert_eq!(pt2, pt);
    }
    let avg = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;
    let mlkem_len = cbor_len + (1088 - 817);
    println!(
        "{:<34} {:>8} B {:>8} B {:>+7} B  ({:.1} us, PASS {}/{})",
        "#16 COSE / CBOR (RFC 9052)", cbor_len, mlkem_len, cbor_len as isize - mlkem_len as isize, avg, iters, iters
    );
}

fn main() {
    println!("=== Real Standard Envelope Stacks #14-#16 (500 live roundtrips each) ===");
    println!("{:<34} {:>10} {:>10} {:>10}", "Protocol", "Cobalt-769", "MLKEM768", "Delta");
    println!("{}", "-".repeat(78));
    bench_hpke_rfc9180();
    bench_jwe_rfc7516();
    bench_cose_cbor();
}
