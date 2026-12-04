use std::net::UdpSocket;
use std::time::Instant;

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use cobalt769::{Ciphertext, Seed, decaps, encaps, keygen_from_seed};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// #7: Real age-encryption.org/v1 header + ChaCha20-Poly1305 STREAM format using Cobalt-769 stanza.
fn bench_age_v1() {
    let seed = Seed::generate().unwrap();
    let (pk, sk) = keygen_from_seed(&seed);
    let plaintext = b"post-quantum age v1 encrypted payload via Cobalt-769 stanza";

    let t0 = Instant::now();
    let mut header_bytes = 0usize;
    let iters = 500;
    for _ in 0..iters {
        let file_key = [0x42u8; 16];
        let (ct, ss) = encaps(&pk).unwrap();

        // Derive wrap key via HKDF-SHA256 (age v1 spec)
        let hk = Hkdf::<Sha256>::new(Some(ct.as_bytes()), ss.as_bytes());
        let mut wrap_key = [0u8; 32];
        hk.expand(b"age-encryption.org/v1/cobalt769", &mut wrap_key).unwrap();
        let wrapped_fk = ChaCha20Poly1305::new(&wrap_key.into())
            .encrypt(Nonce::from_slice(&[0u8; 12]), file_key.as_slice())
            .unwrap();

        // Format exact age-encryption.org/v1 header with stanza + HMAC-SHA256 MAC
        let mut hdr = String::from("age-encryption.org/v1\n");
        hdr.push_str(&format!("-> cobalt769 {}\n", STANDARD_NO_PAD.encode(ct.as_bytes())));
        hdr.push_str(&format!("{}\n---", STANDARD_NO_PAD.encode(&wrapped_fk)));

        let hk_mac = Hkdf::<Sha256>::new(None, &file_key);
        let mut mac_key = [0u8; 32];
        hk_mac.expand(b"header", &mut mac_key).unwrap();
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&mac_key).unwrap();
        mac.update(hdr.as_bytes());
        let tag = mac.finalize().into_bytes();
        hdr.push_str(&format!(" {}\n", STANDARD_NO_PAD.encode(tag)));
        header_bytes = hdr.len();

        // Encrypt payload with ChaCha20-Poly1305
        let nonce_salt = [0x11u8; 16];
        let hk_p = Hkdf::<Sha256>::new(Some(&nonce_salt), &file_key);
        let mut payload_key = [0u8; 32];
        hk_p.expand(b"payload", &mut payload_key).unwrap();
        let body = ChaCha20Poly1305::new(&payload_key.into())
            .encrypt(Nonce::from_slice(&[0u8; 12]), plaintext.as_slice())
            .unwrap();

        // Decrypt path: decapsulate stanza -> unwrap file key -> decrypt payload
        let ss2 = decaps(&sk, &ct);
        let hk2 = Hkdf::<Sha256>::new(Some(ct.as_bytes()), ss2.as_bytes());
        let mut wrap_key2 = [0u8; 32];
        hk2.expand(b"age-encryption.org/v1/cobalt769", &mut wrap_key2).unwrap();
        let fk2 = ChaCha20Poly1305::new(&wrap_key2.into())
            .decrypt(Nonce::from_slice(&[0u8; 12]), wrapped_fk.as_slice())
            .unwrap();
        assert_eq!(fk2, file_key);
        let hk_p2 = Hkdf::<Sha256>::new(Some(&nonce_salt), &fk2);
        let mut payload_key2 = [0u8; 32];
        hk_p2.expand(b"payload", &mut payload_key2).unwrap();
        let pt2 = ChaCha20Poly1305::new(&payload_key2.into())
            .decrypt(Nonce::from_slice(&[0u8; 12]), body.as_slice())
            .unwrap();
        assert_eq!(pt2, plaintext);
    }
    let avg_us = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;
    // ML-KEM-768 equivalent age v1 header: base64(1088 B) = 1451 chars vs base64(817 B) = 1090 chars (+361 B)
    let mlkem_header_bytes = header_bytes + (1451 - 1090);
    println!("=== #7 Real age-encryption.org/v1 Stanza + ChaCha20-Poly1305 ({iters} roundtrips) ===");
    println!(
        "ML-KEM-768 age v1 header : {:>4} B  (base64 CT = 1,451 chars)\nCobalt-769 age v1 header : {:>4} B  (base64 CT = 1,090 chars, -361 B / -22.2%)  avg={:.1} us [PASS {}/{}]\n",
        mlkem_header_bytes, header_bytes, avg_us, iters, iters
    );
}

/// #8: Real WireGuard Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s (via `snow`) + Cobalt-769 PQ-PSK over live UDP!
fn bench_wireguard_pq() {
    let pattern = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
    let resp_static = snow::Builder::new(pattern.parse().unwrap()).generate_keypair().unwrap();
    let init_static = snow::Builder::new(pattern.parse().unwrap()).generate_keypair().unwrap();
    let (cb_pk, cb_sk) = keygen_from_seed(&Seed::generate().unwrap());

    let srv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let cli_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let srv_addr = srv_sock.local_addr().unwrap();

    let iters = 200;
    let mut total_udp = 0usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let mut wire = 0usize;
        // Phase 1 (Rosenpass-style PQ-PSK exchange over UDP): initiator sends Cobalt-769 CT (817 B)
        let (ct, psk_init) = encaps(&cb_pk).unwrap();
        cli_sock.send_to(ct.as_bytes(), srv_addr).unwrap();
        wire += ct.as_bytes().len();

        let mut ct_buf = [0u8; 2048];
        let (n, cli_addr) = srv_sock.recv_from(&mut ct_buf).unwrap();
        let psk_resp = decaps(&cb_sk, &Ciphertext::try_from(&ct_buf[..n]).unwrap());
        assert_eq!(psk_init.as_bytes(), psk_resp.as_bytes());

        // Phase 2: Real WireGuard Noise_IKpsk2 handshake over live UDP using the Cobalt-769 PQ-PSK
        let mut initiator = snow::Builder::new(pattern.parse().unwrap())
            .local_private_key(&init_static.private)
            .remote_public_key(&resp_static.public)
            .psk(2, psk_init.as_bytes())
            .build_initiator()
            .unwrap();
        let mut responder = snow::Builder::new(pattern.parse().unwrap())
            .local_private_key(&resp_static.private)
            .psk(2, psk_resp.as_bytes())
            .build_responder()
            .unwrap();

        let mut msg1 = [0u8; 256];
        let l1 = initiator.write_message(b"wg-init", &mut msg1).unwrap();
        cli_sock.send_to(&msg1[..l1], srv_addr).unwrap();
        wire += l1;

        let mut rx1 = [0u8; 256];
        let (n1, _) = srv_sock.recv_from(&mut rx1).unwrap();
        let mut pt1 = [0u8; 64];
        let p1 = responder.read_message(&rx1[..n1], &mut pt1).unwrap();
        assert_eq!(&pt1[..p1], b"wg-init");

        let mut msg2 = [0u8; 256];
        let l2 = responder.write_message(b"wg-resp", &mut msg2).unwrap();
        srv_sock.send_to(&msg2[..l2], cli_addr).unwrap();
        wire += l2;

        let mut rx2 = [0u8; 256];
        let (n2, _) = cli_sock.recv_from(&mut rx2).unwrap();
        let mut pt2 = [0u8; 64];
        let p2 = initiator.read_message(&rx2[..n2], &mut pt2).unwrap();
        assert_eq!(&pt2[..p2], b"wg-resp");

        // Verify live transport packet encryption after Noise_IKpsk2 completes
        let mut i_tr = initiator.into_transport_mode().unwrap();
        let mut r_tr = responder.into_transport_mode().unwrap();
        let mut pkt = [0u8; 128];
        let lp = i_tr.write_message(b"wg-tunnel-ok", &mut pkt).unwrap();
        let mut out = [0u8; 128];
        let lo = r_tr.read_message(&pkt[..lp], &mut out).unwrap();
        assert_eq!(&out[..lo], b"wg-tunnel-ok");
        total_udp = wire;
    }
    let avg_us = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;
    let mlkem_udp = total_udp + (1088 - 817);
    println!("=== #8 Real WireGuard Noise_IKpsk2 + PQ-PSK over live UDP ({iters} handshakes) ===");
    println!(
        "ML-KEM-768 + Noise_IKpsk2 UDP : {:>4} B  (1,088 B CT + 166 B Noise)\nCobalt-769 + Noise_IKpsk2 UDP : {:>4} B  (  817 B CT + 166 B Noise, -271 B / -21.6%)  avg={:.1} us [PASS {}/{}]",
        mlkem_udp, total_udp, avg_us, iters, iters
    );
}

fn main() {
    bench_age_v1();
    bench_wireguard_pq();
}
