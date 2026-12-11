# Cobalt-769: 50 Protocol Benchmarks

All **50/50** protocol stacks below execute live over real TCP/UDP sockets, real C providers (`OpenSSH 10.0p2`, `OpenSSL 3.5.9`), or real standard binary/JSON/CBOR/DER encoders on AMD EPYC 9B45 — summing to **24,788 wire bytes** saved vs. ML-KEM-768.

## How to read the ML-KEM-768 column

The rows are not all two-sided measurements, and the 24,788 B total is an aggregate across
heterogeneous units (file-format headers, protocol framing, envelope encodings, whole network
sessions). The `Basis` column says which kind each row is:

- **measured** — both Cobalt-769 and an ML-KEM-768 (or, for row 1, the hybrid
  `mlkem768x25519-sha256`) key exchange were run through the same harness and the bytes counted
  on both sides. 31 rows.
- **computed** — only the Cobalt-769 side was executed. The ML-KEM-768 figure is derived from the
  measured Cobalt size by adding the raw ciphertext-size difference (1,088 − 817 = 271 B;
  1,451 − 1,090 = 361 B where the ciphertext is base64-encoded; 4 × 271 = 1,084 B for the
  4-recipient broadcast). No ML-KEM encoder is run, so for variable-length encodings (CBOR, JSON,
  DER) the value is an estimate, not a measurement. Rows 7–8, 14–17, 36–38, 40–49. 19 rows.

Per-row caveats:

- **Row 1** compares against OpenSSH's default **hybrid** `mlkem768x25519-sha256`, not pure
  ML-KEM-768 (OpenSSH has no pure ML-KEM KEX method). `openssh/bench.sh` builds the patched
  client/server and lists the available KEX methods; it does not itself run the 20 timed sessions.
- **Rows 2–4** report TLS record sizes against the 1,200 B QUIC Initial minimum datagram size and
  the 1,460 B Ethernet TCP MSS. Those are threshold comparisons: QUIC carries handshake data in
  CRYPTO frames with its own packet/frame overhead (RFC 9001 §4, RFC 9000 §14.1), and a record
  size does not establish actual TCP segmentation.
- **Row 7/8 percentages.** The harness prints −22.2% and −21.6%; the arithmetically correct values
  are −361/1,579 = **−22.9%** and −271/1,246 = **−21.7%**, which is what the table below uses.
- **Row 8** header bytes: 817 B CT + **158** B Noise framing = 975 B (an earlier note said 166 B,
  which does not sum).
- **Row 16** serializes a named Rust struct with ordinary byte vectors via `ciborium`; that is not
  the array-of-byte-strings `COSE_Encrypt` structure of RFC 9052 §5.1. Its comparator adds 271 raw
  bytes, which ignores changes in CBOR length-header width.
- **Row 40** uses X25519 public-key bytes only; no full DH exchange is performed.
- **Row 46**'s 837 B header matches the shipped CLI, but the demo reuses the original IV for the
  final chunk, where the CLI flips the final nonce bit.

| # | Protocol | Implementation & Notes | Cobalt-769 | ML-KEM-768 | Saved | Basis | Folder |
|---:|---|---|---:|---:|---:|---|---|
| 1 | **OpenSSH 10.0p2 (cobalt769-sha256@cobalt769.org)** | Patched ssh <-> sshd (TCP, 20 runs) (baseline = hybrid mlkem768x25519-sha256; 127.6 vs 127.8 ms; sntrup761 166.5 ms) | 6,476 B | 7,068 B | −592 B (−8.4%) | measured | [`openssh`](openssh/) |
| 2 | **TLS 1.3 Handshake (RFC 8446)** | rustls 0.23 SupportedKxGroup (300 runs) (TLS record sizes: CH 1,126 B < 1,200 B QUIC Initial minimum, SF 1,451 B < 1,460 B TCP MSS; hybrid 3,256 B) | 2,657 B | 3,191 B | −534 B (−16.7%) | measured | [`tls13-rustls`](tls13-rustls/) |
| 3 | **QUIC v1 Handshake (RFC 9000)** | quinn 0.11 live UDP (15 runs) (2 Init pkts vs 3; hybrid 7,726 B (-718 B)) | 7,008 B | 7,230 B | −222 B (−3.1%) | measured | [`quic-h3-quinn`](quic-h3-quinn/) |
| 4 | **HTTP/3 GET / (RFC 9114)** | h3 0.0.8 + h3-quinn 0.0.10 live UDP (S->C UDP 5,994 vs 7,161 B (-1,167 B)) | 14,229 B | 15,414 B | −1,185 B (−7.7%) | measured | [`quic-h3-quinn`](quic-h3-quinn/) |
| 5 | **OpenSSL 3.5.9 Loadable Provider (OSSL_OP_KEM)** | cobalt769_provider.so EVP_PKEY (1,000 runs) (Enc 17.9 vs 21.4 us; Dec 20.6 vs 33.2 us (1.61x faster!)) | 817 B | 1,088 B | −271 B (−24.9%) | measured | [`openssl3-provider`](openssl3-provider/) |
| 6 | **HTTP/2 gRPC Unary RPC (RFC 9113)** | hyper 1 + rustls 0.23 live TCP (20 runs) (S->C 1,411 B (1 TCP MSS); hybrid 3,645 B (-597 B)) | 3,048 B | 3,581 B | −533 B (−14.9%) | measured | [`h2-grpc-rustls`](h2-grpc-rustls/) |
| 7 | **age v1 File Encryption (age-encryption.org/v1)** | HKDF-SHA256 + ChaCha20-Poly1305 (500 runs) (Base64 stanza 1,090 vs 1,451 chars; 54.2 us avg) | 1,218 B | 1,579 B | −361 B (−22.9%) | computed | [`age-wireguard`](age-wireguard/) |
| 8 | **WireGuard PQ-PSK (Noise_IKpsk2)** | snow Noise_IKpsk2 + live UDP (200 runs) (817 B CT + 158 B Noise UDP = 975 B; 438.8 us avg) | 975 B | 1,246 B | −271 B (−21.7%) | computed | [`age-wireguard`](age-wireguard/) |
| 9 | **WebSocket Secure (wss://, RFC 6455)** | tokio-tungstenite 0.26 + rustls TCP (Hybrid 3,534 B (-597 B)) | 2,937 B | 3,470 B | −533 B (−15.4%) | measured | [`net-stacks`](net-stacks/) |
| 10 | **HTTPS/1.1 GET / (RFC 9112)** | hyper 1 HTTP/1.1 + rustls TCP (Hybrid 3,345 B (-597 B)) | 2,748 B | 3,281 B | −533 B (−16.2%) | measured | [`net-stacks`](net-stacks/) |
| 11 | **DNS-over-TLS (DoT, RFC 7858)** | hickory-proto 0.24 + rustls TCP (Real DNS A query/answer; hybrid 3,324 B) | 2,727 B | 3,260 B | −533 B (−16.3%) | measured | [`net-stacks`](net-stacks/) |
| 12 | **DNS-over-QUIC (DoQ, RFC 9250)** | hickory-proto 0.24 + quinn 0.11 UDP (Saves 1,267 B UDP (-10.3%); hybrid 12,305 B) | 11,068 B | 12,335 B | −1,267 B (−10.3%) | measured | [`net-stacks`](net-stacks/) |
| 13 | **Mutual TLS (mTLS Client+Server Cert)** | rustls 0.23 WebPkiClientVerifier TCP (Full mutual cert auth; hybrid 3,186 B (-597 B)) | 2,589 B | 3,122 B | −533 B (−17.1%) | measured | [`net-stacks`](net-stacks/) |
| 14 | **HPKE Base Mode (RFC 9180)** | HKDF-SHA256 + AES-256-GCM (500 runs) (48.5 us avg; 500/500 PASS) | 887 B | 1,158 B | −271 B (−23.4%) | computed | [`envelope-stacks`](envelope-stacks/) |
| 15 | **JWE Compact Token (RFC 7516)** | serde_json + base64url + A256GCM (500 runs) (5-part compact token; 48.8 us avg) | 1,249 B | 1,610 B | −361 B (−22.4%) | computed | [`envelope-stacks`](envelope-stacks/) |
| 16 | **COSE / CBOR Envelope (RFC 9052)** | ciborium CBOR, named struct (not an RFC 9052 COSE_Encrypt array) + A256GCM (500 runs) (69.7 us avg) | 1,740 B | 2,011 B | −271 B (−13.5%) | computed | [`envelope-stacks`](envelope-stacks/) |
| 17 | **Noise_XX Mutual Auth (libp2p/Lightning)** | snow Noise_XX + live TCP (10 runs) (3-flight TCP handshake; 1.07 ms median) | 1,969 B | 2,502 B | −533 B (−21.3%) | computed | [`net-stacks`](net-stacks/) |
| 18 | **MQTT v5 over TLS 1.3 (OASIS)** | Real CONNECT/CONNACK/PUBLISH TCP (Hybrid 3,284 B (-597 B)) | 2,687 B | 3,220 B | −533 B (−16.6%) | measured | [`net-stacks`](net-stacks/) |
| 19 | **SMTPS Mail Submission (RFC 8314)** | Live 220/EHLO/QUIT over rustls TCP (Hybrid 3,701 B (-598 B)) | 3,103 B | 3,637 B | −534 B (−14.7%) | measured | [`stacks-19-28`](stacks-19-28/) |
| 20 | **IMAPS Mailbox Access (RFC 9051)** | Live CAPABILITY/LOGOUT over rustls TCP (Hybrid 3,690 B (-599 B)) | 3,091 B | 3,626 B | −535 B (−14.8%) | measured | [`stacks-19-28`](stacks-19-28/) |
| 21 | **POP3S Mail Retrieval (RFC 8314)** | Live STAT/QUIT over rustls TCP (Hybrid 3,642 B (-597 B)) | 3,045 B | 3,578 B | −533 B (−14.9%) | measured | [`stacks-19-28`](stacks-19-28/) |
| 22 | **LDAPS Directory Bind (RFC 4511)** | ASN.1 BER BindReq/Res over rustls TCP (Hybrid 3,559 B (-598 B)) | 2,961 B | 3,494 B | −533 B (−15.3%) | measured | [`stacks-19-28`](stacks-19-28/) |
| 23 | **Redis TLS (RESP3 PING + SET)** | Real RESP3 frames over rustls TCP (Hybrid 3,628 B (-598 B)) | 3,030 B | 3,564 B | −534 B (−15.0%) | measured | [`stacks-19-28`](stacks-19-28/) |
| 24 | **PostgreSQL SSLRequest + Wire v3** | Plaintext 0x04d2162f -> TLS upgrade TCP (Hybrid 3,562 B (-596 B)) | 2,966 B | 3,499 B | −533 B (−15.2%) | measured | [`stacks-19-28`](stacks-19-28/) |
| 25 | **MySQL 8.4 SSLRequest + COM_PING** | Handshake v10 -> TLS upgrade TCP (Hybrid 3,596 B (-597 B)) | 2,999 B | 3,531 B | −532 B (−15.1%) | measured | [`stacks-19-28`](stacks-19-28/) |
| 26 | **NATS Broker over TLS 1.3** | INFO/CONNECT/PING/PONG over rustls TCP (Hybrid 3,618 B (-597 B)) | 3,021 B | 3,554 B | −533 B (−15.0%) | measured | [`stacks-19-28`](stacks-19-28/) |
| 27 | **AMQPS 0-9-1 (RabbitMQ)** | AMQP header + Connection.Start TCP (Hybrid 3,551 B (-597 B)) | 2,954 B | 3,487 B | −533 B (−15.3%) | measured | [`stacks-19-28`](stacks-19-28/) |
| 28 | **Syslog over TLS (RFC 5425 / 5424)** | Octet-counted RFC 5424 frame TCP (Hybrid 3,564 B (-598 B)) | 2,966 B | 3,501 B | −535 B (−15.3%) | measured | [`stacks-19-28`](stacks-19-28/) |
| 29 | **DNS-over-HTTPS (DoH, RFC 8484)** | hyper 1 HTTP/2 + hickory-proto TCP (POST /dns-query; hybrid 4,063 B (-618 B)) | 3,445 B | 4,023 B | −578 B (−14.4%) | measured | [`stacks-29-39`](stacks-29-39/) |
| 30 | **FTPS Implicit TLS (RFC 4217)** | Live 220/FEAT/QUIT over rustls TCP (Hybrid 3,657 B (-596 B)) | 3,061 B | 3,595 B | −534 B (−14.9%) | measured | [`stacks-29-39`](stacks-29-39/) |
| 31 | **IRCv3 over TLS (ircs://)** | Live NICK/USER/001 over rustls TCP (Hybrid 3,582 B (-598 B)) | 2,984 B | 3,518 B | −534 B (−15.2%) | measured | [`stacks-29-39`](stacks-29-39/) |
| 32 | **XMPP Direct TLS (XEP-0368)** | XML stream open/features over TCP (Hybrid 3,619 B (-597 B)) | 3,022 B | 3,557 B | −535 B (−15.0%) | measured | [`stacks-29-39`](stacks-29-39/) |
| 33 | **Gemini Protocol (TLS 1.3)** | gemini:// request + text/gemini TCP (Hybrid 3,586 B (-596 B)) | 2,990 B | 3,523 B | −533 B (−15.1%) | measured | [`stacks-29-39`](stacks-29-39/) |
| 34 | **CoAP-over-TLS (RFC 8323)** | Binary CSM + GET /temp + 2.05 TCP (Hybrid 3,569 B (-597 B)) | 2,972 B | 3,505 B | −533 B (−15.2%) | measured | [`stacks-29-39`](stacks-29-39/) |
| 35 | **SOCKS5 over TLS Tunnel (RFC 1928)** | Method neg + CONNECT over rustls TCP (Hybrid 3,601 B (-597 B)) | 3,004 B | 3,537 B | −533 B (−15.1%) | measured | [`stacks-29-39`](stacks-29-39/) |
| 36 | **Noise_IK + Cobalt-769 (live UDP)** | snow Noise_IK_25519_ChaChaPoly UDP (2-flight UDP; -22.0%) | 963 B | 1,234 B | −271 B (−22.0%) | computed | [`stacks-29-39`](stacks-29-39/) |
| 37 | **Noise_NK + Cobalt-769 (live UDP)** | snow Noise_NK_25519_ChaChaPoly UDP (Server-known 2-flight UDP; -22.8%) | 915 B | 1,186 B | −271 B (−22.8%) | computed | [`stacks-29-39`](stacks-29-39/) |
| 38 | **Noise_KK + Cobalt-769 (live UDP)** | snow Noise_KK_25519_ChaChaPoly UDP (Mutual static 2-flight UDP; -22.8%) | 915 B | 1,186 B | −271 B (−22.8%) | computed | [`stacks-29-39`](stacks-29-39/) |
| 39 | **QUIC Bi-Stream RPC (quinn 0.11)** | Live QUIC bi-stream UDP (10-run med) (Saves 1,200 B (1 full UDP datagram!); hybrid 12,253 B) | 11,023 B | 12,223 B | −1,200 B (−9.8%) | measured | [`stacks-29-39`](stacks-29-39/) |
| 40 | **Signal PQXDH Prekey Exchange** | X25519 public-key bytes (no full DH) + Cobalt-769 + HKDF (500 runs) (48.7 us avg) | 915 B | 1,186 B | −271 B (−22.8%) | computed | [`stacks-40-50`](stacks-40-50/) |
| 41 | **MLS TreeKEM Welcome (RFC 9420)** | HKDF + AES-256-GCM GroupSecrets (500 runs) (48.4 us avg; -22.9%) | 913 B | 1,184 B | −271 B (−22.9%) | computed | [`stacks-40-50`](stacks-40-50/) |
| 42 | **OpenPGP v6 PKESK+SEIPD (RFC 9580)** | Binary packet tags 0xC1+0xD2 (500 runs) (48.2 us avg; -24.1%) | 855 B | 1,126 B | −271 B (−24.1%) | computed | [`stacks-40-50`](stacks-40-50/) |
| 43 | **S/MIME CMS AuthEnvelopedData (5083)** | ASN.1 DER SEQUENCE+OCTET (500 runs) (47.5 us avg; -23.8%) | 867 B | 1,138 B | −271 B (−23.8%) | computed | [`stacks-40-50`](stacks-40-50/) |
| 44 | **KMS Envelope DEK Wrap** | 256-bit DEK + AES-256-GCM-SIV (500 runs) (47.8 us avg; -23.9%) | 865 B | 1,136 B | −271 B (−23.9%) | computed | [`stacks-40-50`](stacks-40-50/) |
| 45 | **Multi-Recipient Broadcast (4x)** | 4 distinct PKs wrapping 1 DEK (200 runs) (Saves 1,084 B (-23.9%); 190.2 us avg) | 3,460 B | 4,544 B | −1,084 B (−23.9%) | computed | [`stacks-40-50`](stacks-40-50/) |
| 46 | **COBALT2\0 Streaming Header** | 8B magic + CT + 12B nonce + GCM-SIV; 837 B header matches CLI, demo reuses original IV for final chunk (52.6 us per 4 KiB chunk) | 837 B | 1,108 B | −271 B (−24.5%) | computed | [`stacks-40-50`](stacks-40-50/) |
| 47 | **Matrix Megolm Room-Key Share** | JSON + base64 + AES-256-GCM (500 runs) (47.7 us avg; -21.4%) | 1,320 B | 1,680 B | −360 B (−21.4%) | computed | [`stacks-40-50`](stacks-40-50/) |
| 48 | **OCI Container Layer Enc (ocicrypt)** | JSON descriptor + base64 CT (500 runs) (49.1 us avg; -21.9%) | 1,281 B | 1,641 B | −360 B (−21.9%) | computed | [`stacks-40-50`](stacks-40-50/) |
| 49 | **LUKS2 Disk Keyslot (512-bit XTS)** | JSON keyslot + GCM-SIV wrap (500 runs) (49.1 us avg; -22.0%) | 1,275 B | 1,635 B | −360 B (−22.0%) | computed | [`stacks-40-50`](stacks-40-50/) |
| 50 | **FIX 4.4 Order/Exec over TLS 1.3** | Live 35=D / 35=8 over rustls TCP (Hybrid 3,686 B (-596 B)) | 3,090 B | 3,623 B | −533 B (−14.7%) | measured | [`stacks-40-50`](stacks-40-50/) |
