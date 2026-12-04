# Cobalt-769 Across 50 Open Encrypted Protocols & Workflows

> **Methodology note:** Full-stack upstream protocol integrations live in [`examples/openssh/`](../openssh/) (patched OpenSSH 10.0p2) and [`examples/tls13-rustls/`](../tls13-rustls/) (real `rustls 0.23` TLS 1.3). The 50 rows below are live `Cobalt-769` + `AES-256-GCM-SIV` wire-framing models (not 50 patched third-party daemons), each verified live with encaps/decaps + AEAD roundtrip + 1-bit ciphertext tamper rejection on AMD EPYC 9B45 (`-C target-cpu=native`).

| # | Category | Protocol / Workflow | Cobalt-769 | ML-KEM-768 | Saved | Time (µs) | Status |
|---:|---|---|---:|---:|---:|---:|---|
| 1 | Transport | OpenSSH KEX (cobalt769-sha256) | 1,915 B | 2,448 B | −533 B (−21.8%) | 99.8 | PASS |
| 2 | Transport | TLS 1.3 ClientHello/ServerHello | 2,087 B | 2,620 B | −533 B (−20.3%) | 76.4 | PASS |
| 3 | Transport | QUIC v1 Initial Handshake | 2,031 B | 2,564 B | −533 B (−20.8%) | 75.0 | PASS |
| 4 | Transport | WireGuard PQ-PSK (Noise_IKpsk2) | 1,935 B | 2,468 B | −533 B (−21.6%) | 75.0 | PASS |
| 5 | Transport | Noise_XX_Cobalt769_AESGCMSIV | 1,907 B | 2,440 B | −533 B (−21.8%) | 88.6 | PASS |
| 6 | Transport | Noise_IK_Cobalt769_AESGCMSIV | 1,073 B | 1,344 B | −271 B (−20.2%) | 50.3 | PASS |
| 7 | Transport | Noise_NK_Cobalt769_AESGCMSIV | 1,057 B | 1,328 B | −271 B (−20.4%) | 48.8 | PASS |
| 8 | Transport | Noise_KK_Cobalt769 Mutual Auth | 3,654 B | 4,720 B | −1,066 B (−22.6%) | 98.6 | PASS |
| 9 | Transport | DTLS 1.3 Datagram Handshake | 1,983 B | 2,516 B | −533 B (−21.2%) | 74.7 | PASS |
| 10 | Transport | IPsec IKEv2 KE Payload | 1,959 B | 2,492 B | −533 B (−21.4%) | 79.5 | PASS |
| 11 | Transport | Tor ntor-v3 PQ Circuit Cell | 1,903 B | 2,436 B | −533 B (−21.9%) | 75.2 | PASS |
| 12 | Transport | HTTP/3 ALPN Session Bootstrap | 2,075 B | 2,608 B | −533 B (−20.4%) | 75.2 | PASS |
| 13 | Transport | gRPC mTLS Channel Keying | 3,750 B | 4,816 B | −1,066 B (−22.1%) | 99.3 | PASS |
| 14 | Transport | WebRTC DTLS-SRTP Media Keying | 1,951 B | 2,484 B | −533 B (−21.5%) | 75.4 | PASS |
| 15 | Transport | MQTT-TLS IoT Broker Handshake | 1,915 B | 2,448 B | −533 B (−21.8%) | 74.9 | PASS |
| 16 | Messaging | Signal PQXDH Prekey Exchange | 1,233 B | 1,504 B | −271 B (−18.0%) | 49.1 | PASS |
| 17 | Messaging | MLS (RFC 9420) TreeKEM Leaf | 1,017 B | 1,288 B | −271 B (−21.0%) | 49.0 | PASS |
| 18 | Messaging | Matrix Megolm PQ Session Share | 1,153 B | 1,424 B | −271 B (−19.0%) | 49.1 | PASS |
| 19 | Messaging | age-encryption Recipient Stanza | 1,961 B | 2,232 B | −271 B (−12.1%) | 50.3 | PASS |
| 20 | Messaging | OpenPGP v6 PKESK KEM Packet | 1,457 B | 1,728 B | −271 B (−15.7%) | 49.5 | PASS |
| 21 | Messaging | S/MIME CMS AuthEnvelopedData | 1,505 B | 1,776 B | −271 B (−15.3%) | 49.6 | PASS |
| 22 | Messaging | JWE Compact PQ-KEM Token | 1,205 B | 1,476 B | −271 B (−18.4%) | 49.0 | PASS |
| 23 | Messaging | Kerberos PKINIT PQ Ticket | 2,003 B | 2,536 B | −533 B (−21.0%) | 75.0 | PASS |
| 24 | Messaging | FIDO2/CTAP2 Session Channel | 1,891 B | 2,424 B | −533 B (−22.0%) | 74.9 | PASS |
| 25 | Messaging | Passkey / E2EE Recovery Vault | 1,457 B | 1,728 B | −271 B (−15.7%) | 52.9 | PASS |
| 26 | Storage | COBALT2 Streaming File Envelope | 4,997 B | 5,268 B | −271 B (−5.1%) | 53.6 | PASS |
| 27 | Storage | KMS Envelope DEK Wrap | 953 B | 1,224 B | −271 B (−22.1%) | 49.0 | PASS |
| 28 | Storage | Multi-Recipient Broadcast (4x) | 4,564 B | 5,648 B | −1,084 B (−19.2%) | 194.8 | PASS |
| 29 | Storage | S3 Client-Side Object Envelope | 2,981 B | 3,252 B | −271 B (−8.3%) | 58.3 | PASS |
| 30 | Storage | SQLite/WAL Page-Key Seal | 5,009 B | 5,280 B | −271 B (−5.1%) | 53.2 | PASS |
| 31 | Storage | Git Packfile Encrypted Push | 2,977 B | 3,248 B | −271 B (−8.3%) | 51.2 | PASS |
| 32 | Storage | Backup Snapshot (restic-style) | 2,973 B | 3,244 B | −271 B (−8.4%) | 50.9 | PASS |
| 33 | Storage | Secret Manager Transit Wrap | 1,045 B | 1,316 B | −271 B (−20.6%) | 49.0 | PASS |
| 34 | Storage | Redis/KV Encrypted Value Blob | 1,165 B | 1,436 B | −271 B (−18.9%) | 49.0 | PASS |
| 35 | Storage | OCI Container Layer Encryption | 5,041 B | 5,312 B | −271 B (−5.1%) | 53.2 | PASS |
| 36 | Storage | LUKS2-style Disk Keyslot Wrap | 1,009 B | 1,280 B | −271 B (−21.2%) | 48.7 | PASS |
| 37 | Storage | TEE/HSM Attested Channel | 3,750 B | 4,816 B | −1,066 B (−22.1%) | 98.4 | PASS |
| 38 | Storage | Ephemeral Dead-Drop SealedBox | 1,413 B | 1,684 B | −271 B (−16.1%) | 49.3 | PASS |
| 39 | Distributed | Raft Peer Transport Rekey | 1,899 B | 2,432 B | −533 B (−21.9%) | 75.3 | PASS |
| 40 | Distributed | Kafka/NATS Stream Event Seal | 1,433 B | 1,704 B | −271 B (−15.9%) | 52.4 | PASS |
| 41 | Distributed | libp2p Noise-PQ Peer Stream | 1,915 B | 2,448 B | −533 B (−21.8%) | 75.1 | PASS |
| 42 | Distributed | DNS-over-QUIC (DoQ) Bootstrap | 1,987 B | 2,520 B | −533 B (−21.2%) | 75.0 | PASS |
| 43 | Distributed | BGPsec/RPKI Session Keying | 1,907 B | 2,440 B | −533 B (−21.8%) | 75.3 | PASS |
| 44 | AI/Systems | Federated Learning Gradient Seal | 5,025 B | 5,296 B | −271 B (−5.1%) | 53.4 | PASS |
| 45 | AI/Systems | Model Weights (safetensors) Seal | 5,025 B | 5,296 B | −271 B (−5.1%) | 53.4 | PASS |
| 46 | AI/Systems | AI Agent-to-Agent (A2A/MCP) Link | 3,862 B | 4,928 B | −1,066 B (−21.6%) | 98.7 | PASS |
| 47 | AI/Systems | Remote Sandbox/VM Exec Channel | 1,975 B | 2,508 B | −533 B (−21.3%) | 75.3 | PASS |
| 48 | Edge/Ind | Firmware OTA Encrypted Bundle | 2,993 B | 3,264 B | −271 B (−8.3%) | 51.2 | PASS |
| 49 | Edge/Ind | Satellite/Drone Telemetry Link | 1,883 B | 2,416 B | −533 B (−22.1%) | 75.3 | PASS |
| 50 | Edge/Ind | FIX/ISO-20022 Financial Message | 1,449 B | 1,720 B | −271 B (−15.8%) | 49.3 | PASS |

Total wire bytes saved across all 50 protocols: **22,521 B**.

```sh
cd examples/protocols && RUSTFLAGS="-C target-cpu=native" cargo run --release
```
