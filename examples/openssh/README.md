# OpenSSH 10.0p2 with `cobalt769-sha256@cobalt769.org`

Adds standalone Cobalt-769 key exchange (`cobalt769-sha256@cobalt769.org`) to real upstream OpenSSH 10.0p2 linked against `cobalt769-ffi`.

## Measured Live `ssh <-> sshd` Results (AMD EPYC 9B45, 20 live sessions each)

| KEX Algorithm | C→S (B) | S→C (B) | Total Session Wire (B) | Delta vs ML-KEM | Median End-to-End |
|---|---:|---:|---:|---:|---:|
| `curve25519-sha256` (classical) | 2,290 | 2,506 | 4,796 | −2,272 B (−32.1%) | 128.8 ms |
| `mlkem768x25519-sha256` (OpenSSH 10 default) | 3,474 | 3,594 | 7,068 | baseline | 127.8 ms |
| `sntrup761x25519-sha512@openssh.com` | 3,466 | 3,546 | 7,012 | −56 B (−0.8%) | 166.5 ms |
| **`cobalt769-sha256@cobalt769.org`** | **3,186** | **3,290** | **6,476** | **−592 B (−8.4%)** | **127.6 ms** |

On the KEX payload itself, `cobalt769-sha256@cobalt769.org` transmits **1,739 B** (`922 B PK + 817 B CT`) vs. **2,336 B** for `mlkem768x25519-sha256` (**−25.6%**).

## Reproduce

```sh
bash examples/openssh/bench.sh
```
