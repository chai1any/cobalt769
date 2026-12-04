# Cobalt-769

**A compact, non-cyclotomic post-quantum Key Encapsulation Mechanism over the Artin–Schreier inert field $\mathbb{F}_{769}[x]/(x^{769} - x - 1)$.**

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust: #![forbid(unsafe_code)]](https://img.shields.io/badge/rust-%23!%5Bforbid(unsafe__code)%5D-orange.svg)](cobalt769-rs/src/lib.rs)
[![Wire Size: 1,739 B (-23.5% vs ML-KEM-768)](https://img.shields.io/badge/PK%2BCT-1%2C739%20B%20(%E2%88%9223.5%25)-brightgreen.svg)](#comparison-vs-ml-kem-768)

> **Research Preview.** Cobalt-769 is a novel, unaudited post-quantum KEM without NIST standardization. Do not use it to protect irreplaceable production secrets without independent cryptanalysis. See [SECURITY.md](SECURITY.md) for the threat model, constant-time scope, and vulnerability reporting.

---

## Highlights

- **23.5% smaller on the wire than ML-KEM-768:** `922 B` public key + `817 B` ciphertext = **`1,739 B` total** (`533 B` smaller than ML-KEM-768's `2,272 B`).
- **Stronger lattice margin on standard proxies:** **`204.3 bits` MATZOV classical** / **`164.0 bits` ChaLoy21 quantum** vs. ML-KEM-768's `196.2` / `155.7` (`lattice-estimator-rs`, GSA, unstructured LWE/NTRU proxy).
- **Zero cyclotomics, zero proper subfields:** Prime degree $p = q = 769$ makes $x^{769} - x - 1$ Artin–Schreier irreducible over $\mathbb{F}_{769}$ with $\operatorname{disc} \equiv -1 \pmod{769}$ (completely inert), $\operatorname{Gal}(K/\mathbb{Q}) = S_{769}$, and trivial automorphism group $\operatorname{Aut}(K/\mathbb{Q}) = \{1\}$.
- **ML-KEM-class speed in pure safe Rust (`#![forbid(unsafe_code)]`):** **`17.9 µs` Encaps**, **`20.6 µs` Decaps**, **`4.5 µs` NTT ring multiply** (AMD EPYC 9B45, `-C target-cpu=native`), and **`24.0 µs` Decaps from Python**.
- **Zero hardware `div`/`idiv` across optimization levels:** Explicit Barrett arithmetic and a self-wiping `keccak::f1600` sponge verified at `opt-level = "z"`, `"s"`, `2`, and `3` (portable & native) via [`tools/check_no_div.sh`](cobalt769-rs/tools/check_no_div.sh).
- **Batteries included:** Pure safe Rust library (`cobalt769-rs`), C99/C11 shared & static library (`cobalt769-ffi`), zero-dependency Python `ctypes` SDK, 64 KiB chunked streaming AEAD CLI (`COBALT2\0` + AES-256-GCM-SIV), and standalone Python/NumPy reference.

---

## Comparison vs. ML-KEM-768

All lattice security estimates were computed on the same `lattice-estimator-rs` build (`commit 914380675`, GSA, unstructured LWE/NTRU proxy). Hardware timings were measured on an AMD EPYC 9B45 (logical CPU 12, `rustc 1.95.0`).

| Metric | ML-KEM-768 (FIPS 203) | Cobalt-769 (`Q2 = 360`) | Delta |
|---|---:|---:|---|
| **Public Key** | 1,184 B | **922 B** | **−22.1% (−262 B)** |
| **Ciphertext** | 1,088 B | **817 B** | **−24.9% (−271 B)** |
| **Total Wire (`PK + CT`)** | **2,272 B** | **1,739 B** | **−23.5% (−533 B)** |
| **Secret Key Seed** | 64 B | **48 B** *(384-bit)* | −16 B |
| **Algebraic Ring** | $\mathbb{Z}_{3329}[x]/(x^{256}+1)$ *(cyclotomic)* | $\mathbb{F}_{769}[x]/(x^{769}-x-1)$ *(inert prime field)* | **0 proper subfields, $\operatorname{Aut}(K/\mathbb{Q}) = \{1\}$** |
| **MATZOV Classical** *(weakest)* | 196.22 bits | **204.27 bits** *(Key: 210.35b)* | **+8.1 bits** |
| **ChaLoy21 Quantum** *(weakest)* | 155.74 bits | **164.00 bits** *(Key: 168.18b)* | **+8.3 bits** |
| **DFR Bound** | $\approx 2^{-164.8}$ *(heuristic, avg key)* | $\le 2^{-142}$ per-key *(median $2^{-165.2}$, heuristic)* | Integer WHT per-key certificate |
| **Rust Encaps / Decaps (native)** | ~15–20 µs *(AVX2)* | **17.94 µs / 20.59 µs** | Safe Rust, `#![forbid(unsafe_code)]` |
| **Rust Encaps / Decaps (portable)** | — | **53.27 µs / 76.06 µs** | Default `cargo build --release` |

---

## Architecture

1. **Inert Artin–Schreier Field:** $R_q = \mathbb{F}_{769}[x]/(x^{769} - x - 1) \cong \mathbb{F}_{769^{769}}$ is a finite field. Every nonzero $f = 1 + 2f'$ is invertible with probability 1, with zero CRT slot failures and zero linear evaluation factors.
2. **Single-Polynomial NTRU-LWR + `[32, 11, 12]` Extended BCH:** Since $769 = 24 \times 32 + 1$, 24 strided BCH blocks encode 264 message bits (33 B) into one polynomial. Nearest-codeword torus ML decoding runs via a constant-time length-2048 Walsh–Hadamard transform over public generator labels.
3. **Dual-16-bit CRT NTT & Remainder-Tree Packing:** Exact polynomial products in $\mathbb{Z}[x]/(x^{769}-x-1)$ use two 16-bit NTT primes (`12289`, `18433`) with CRT reconstruction, and canonical radix-769 / radix-360 packing uses a 5-level Barrett remainder tree with compile-time reciprocals.
4. **Hardened FO Transform:** 384-bit seed, 384-bit FO pre-key, 384-bit implicit-rejection secret, SHAKE-256 domain prefix `COBALT769/`, strict canonical PK/CT range checks, all-zero PK rejection, and constant-time implicit rejection.

---

## Repository Layout

```text
cobalt769/
├── cobalt769-rs/        # Safe Rust core library (#![forbid(unsafe_code)]), streaming CLI, benches & dudect
├── cobalt769-ffi/       # C99/C11 shared & static library (ABI v1), header, Makefile, Python ctypes SDK
├── reference/           # Standalone Python/NumPy reference specification (Q2 = 360)
├── SECURITY.md          # Threat model, constant-time scope, and vulnerability reporting
├── LICENSE-MIT          # MIT license
└── LICENSE-APACHE       # Apache-2.0 license
```

---

## Quickstart

### Rust

```rust
use cobalt769::{Ciphertext, PublicKey, Seed, decaps, encaps, keygen_from_seed};

let seed = Seed::generate()?;                                              // 48 B stored secret
let (public_key, secret_key) = keygen_from_seed(&seed);
let public_key = PublicKey::try_from(public_key.as_bytes().as_slice())?;   // validates canonical & nonzero
let (ciphertext, sent) = encaps(&public_key)?;
let received = decaps(&secret_key, &Ciphertext::try_from(ciphertext.as_bytes().as_slice())?);
assert_eq!(sent, received);                                                // constant-time equality
```

- All key and secret types (`PublicKey`, `Ciphertext`, `Seed`, `SharedSecret`, `SecretKey`) are opaque `#[repr(transparent)]` types. Secret types zeroize on drop and print as `[REDACTED]`.
- Disable the default `cli` feature (`default-features = false`) for KEM-only builds without AEAD dependencies.
- Enable `hazmat` for `hazmat::encaps_deterministic`, `hazmat::ring_mul`, and `SecretKey::certificate_numerator`.

### Streaming CLI (`COBALT2\0` + AES-256-GCM-SIV)

```sh
(cd cobalt769-rs && cargo build --release --locked --offline --all-features --bins)

cli="$PWD/cobalt769-rs/target/release/cobalt769"
"$cli" keygen recipient.pk recipient.seed
"$cli" seal recipient.pk input.bin encrypted.c7
"$cli" open recipient.seed encrypted.c7 recovered.bin
```

- Streams in **64 KiB chunks** at constant memory (~10 MiB peak for multi-GiB files, ~547 MB/s on EPYC 9B45).
- Binds header, 64-bit chunk index, and final-chunk flag into each chunk's nonce and AAD — rejecting tampering, truncation, extension, and reordering.
- Supports `-` for stdin/stdout, staged `0600` no-overwrite file writes, `--help`, `--version`, and distinct exit codes (`1` I/O, `2` usage, `3` malformed input, `4` authentication failure).

### C99 / C11

Build with `make -C cobalt769-ffi build` (outputs `libcobalt769_ffi.so`, `libcobalt769_ffi.a`, and [`include/cobalt769.h`](cobalt769-ffi/include/cobalt769.h)):

```c
#include "cobalt769.h"

int recover(const uint8_t *seed, size_t seed_len, const uint8_t *ct,
            size_t ct_len, uint8_t secret[COBALT769_SS_BYTES]) {
    cobalt769_expanded_key *key = NULL;
    int status = cobalt769_expand_checked(seed, seed_len, &key);
    if (status == COBALT769_OK) {
        status = cobalt769_decaps_expanded_checked(key, ct, ct_len,
                                                   secret, COBALT769_SS_BYTES);
    }
    cobalt769_expanded_key_free(key);
    return status;
}
```

### Python SDK (Zero External Dependencies)

```sh
PYTHONPATH=cobalt769-ffi/python python3 - <<'PY'
import cobalt769

pk, seed = cobalt769.keygen()
ct, shared = cobalt769.encaps(pk)
with cobalt769.ExpandedKey(seed) as key:
    assert key.decaps(ct) == shared
PY
```

- Accepts `bytes`, `bytearray`, and `memoryview`; verifies ABI version and buffer sizes on load; supports concurrent `decaps` with safe `close()`; exposes mutable-buffer `keygen_into`, `encaps_into`, and `decaps_into`.
- Standalone install: `python3 -m pip install ./cobalt769-ffi` and set `COBALT769_FFI_LIB` to the matching shared library path.

---

## Benchmarks & Timing Verification

Measured on an **AMD EPYC 9B45** (logical CPU 12, `rustc 1.95.0`, CPython 3.13.5). Each cell is the median of 5 run medians (range in parentheses):

| Operation | Samples/run | Portable (`cargo build --release`) | Native (`-C target-cpu=native`) |
|---|---:|---:|---:|
| **Rust Encaps** | 1,000 | 53.27 µs *(53.21–53.34)* | **17.94 µs** *(17.92–17.98)* |
| **Rust Decaps** *(expanded key)* | 1,000 | 76.06 µs *(75.68–76.29)* | **20.59 µs** *(20.42–20.73)* |
| **Rust NTT Ring Multiply** | 1,000 | 33.53 µs *(33.51–33.53)* | **4.49 µs** *(4.39–4.56)* |
| **Rust KeyGen** | 100 | 2,116.45 µs *(2,115.6–2,119.9)* | **642.96 µs** *(637.8–650.2)* |
| **Python SDK Decaps** *(expanded key)* | 500 | 79.7 µs *(79.6–79.9)* | **24.0 µs** *(23.9–24.2)* |

- **Division scan:** `0` `div`/`idiv` instructions in the core library archive across `opt-level = z, s, 2, 3` (portable) and `z, 3` (native).
- **First-order `dudect` smoke test (3 runs × 20,000 samples):** `|t| = 0.311, 1.093, 0.868` (all `< 4.5` PASS).

---

## Reproducing All Checks

```sh
set -eu
native='-C target-cpu=native'

# 1. Format, debug & release tests (41/41), clippy, and rustdoc
for crate in cobalt769-rs cobalt769-ffi; do
  (cd "$crate" && cargo fmt --check)
  (cd "$crate" && RUSTFLAGS= cargo test --all-features --locked --offline)
  (cd "$crate" && RUSTFLAGS="$native" cargo test --release --all-features --locked --offline)
  (cd "$crate" && RUSTFLAGS="$native" cargo clippy --release --all-targets --all-features --locked --offline -- -D warnings)
  (cd "$crate" && RUSTDOCFLAGS='-D warnings' cargo doc --all-features --no-deps --locked --offline)
done

# 2. Zero-division disassembly check across opt levels
RUSTFLAGS= cobalt769-rs/tools/check_no_div.sh z s 2 3
RUSTFLAGS="$native" cobalt769-rs/tools/check_no_div.sh z 3

# 3. C99 shared, C11 static, Python SDK & 4/4 KATs (portable & native)
RUSTFLAGS= make -C cobalt769-ffi test
RUSTFLAGS="$native" make -C cobalt769-ffi test

# 4. Standalone Python/NumPy reference
python3 reference/cobalt769.py
```

*(On a fresh machine without a populated local Cargo cache, drop `--offline` or run `cargo fetch --locked --manifest-path cobalt769-rs/Cargo.toml` first.)*

---

## License

Dual-licensed under either of:
- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
