# Cobalt KEMs

Cobalt-769, Cobalt-769D and Cobalt-1033 are state-of-the-art post-quantum key encapsulation mechanisms over the Artin–Schreier inert prime fields $\mathbb{F}_Q[x]/(x^Q - x - 1)$ — **23.5% smaller than ML-KEM-768** (`1,739 B` vs `2,272 B`), **22.5% smaller than ML-KEM-1024** (`2,431 B` vs `3,136 B`), **17.9 µs / 20.6 µs** in `#![forbid(unsafe_code)]` safe Rust with **zero hardware `div`/`idiv` instructions**, zero cyclotomics, and zero proper subfields.

**Open call to the cryptography community:** Cobalt is a new protocol, not a NIST standard. We openly invite cryptographers, researchers, and security engineers to attack it, red-team the $p = q$ Artin–Schreier field structure, audit the implementation, and try to break it. Until independent cryptanalysis matures, pair Cobalt with X25519 in a hybrid key exchange for production traffic. [Security policy](SECURITY.md)

## Wire formats

| Suite | $Q$ | $Q_2$ | Message | Public key | Ciphertext | PK + CT | Reduction vs ML-KEM |
|---|---:|---:|---:|---:|---:|---:|---|
| Cobalt-769 | 769 | 360 | 33 B | 922 B | 817 B | 1,739 B | 23.5% vs 768 |
| Cobalt-769D | 769 | 600 | 33 B | 922 B | 888 B | 1,810 B | 20.3% vs 768 |
| Cobalt-1033 | 1033 | 448 | 44 B | 1,293 B | 1,138 B | 2,431 B | 22.5% vs 1024 |

Each suite uses a 48-byte secret seed and returns a 32-byte shared secret. Sizes exclude protocol framing. ML-KEM-768 sends 2,272 bytes and ML-KEM-1024 sends 3,136 bytes. [FIPS 203, Table 3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=48)

Raw keys carry no suite identifier. Store the suite with the key, particularly for the two 922-byte public key formats. Each suite prepends its own ASCII domain to SHAKE256 inputs (`COBALT769/`, `COBALT769D/` or `COBALT1033/`). Public-key and ciphertext digests use SHA3-384.

## Construction

Over the Artin–Schreier inert prime field $R_Q = \mathbb{F}_Q[x]/(x^Q - x - 1)$ (with $\operatorname{disc}(x^Q - x - 1) \equiv -1 \pmod{Q}$, $\operatorname{Gal}(K/\mathbb{Q}) = S_Q$, and $\operatorname{Aut}(K/\mathbb{Q}) = \{1\}$):

$$h = g \cdot f^{-1} \in R_Q, \qquad f = 1 + 2f', \qquad c = \left\lfloor \frac{Q_2}{2Q}\left(2(h \cdot r \bmod Q) + Q \cdot v\right) \right\rceil \bmod Q_2$$

Encapsulation multiplies $h$ by a message-derived ternary polynomial $r \leftarrow \mathrm{CBD}(1)$ and adds the BCH-encoded message $v$ after rounding (or dithered rounding $c_i = \left(\lfloor (Q_2 u_i + d_i)/Q \rfloor + \frac{Q_2}{2} v_i\right) \bmod Q_2$ in Cobalt-769D). Decapsulation computes $W = c \cdot f \bmod Q_2$ over $\mathbb{Z}$, ML-decodes $v$, re-encrypts, and selects a shared secret using constant-time implicit rejection. Polynomial encodings are fixed-length little-endian integers in radix $Q$ or $Q_2$. Unpacking uses a Barrett remainder tree.

The $[32, 11, 12]$ extended BCH code occupies 24 strided blocks for degree 769 and 32 blocks for degree 1033. One or nine trailing coefficients, respectively, carry no message bit. Decoding scores all $2^{11} = 2{,}048$ codewords per block with a Walsh–Hadamard transform.

The degree-769 suites multiply with a 2,048-point dual 16-bit CRT NTT modulo $12289$ and $18433$. Cobalt-1033 uses a 4,096-point NTT modulo $998244353$. Before folding by the trinomial, each convolution coefficient has magnitude at most $1033 \times 1032 \times 224 = 238{,}796{,}544 < P/2$. Centering therefore recovers the exact integer.

## Decryption failure

Key generation accepts a candidate only when its integer certificate $C / 2^{448}$ meets the suite threshold.

| Suite | Maximum accepted bound | Rounding model |
|---|---:|---|
| Cobalt-769 | $2^{-142}$ | Deterministic rounding, heuristic noise model |
| Cobalt-769D | $2^{-142}$ | Dithered rounding, conditional Hoeffding bound |
| Cobalt-1033 | $2^{-180}$ | Deterministic rounding, heuristic noise model |

Cobalt-769D uses four little-endian bytes of dither per coefficient. The certificate sums the exact signed forms for all weight-12 supports, upper-bounds the higher weights and includes the finite sampler’s bias. The bound holds for each accepted key and fixed message under fresh uniform encryption bytes, without a rounding-independence assumption. Applying it to the KEM’s deterministic SHAKE256 coins requires the fresh-response random-oracle interpretation.

For Cobalt-1033 the median first-draw $\log_2$ certificate was $-209.06$ across 512 consecutive little-endian seeds starting at zero. Eight candidates exceeded the acceptance threshold and required a retry.

## Security estimates

Cobalt-1033 targets NIST security category 5. The following figures are model estimates in $\log_2$ operations. They use unstructured LWE proxies and leave the security of the structured KEM open. For Cobalt-1033, both cost models selected the dual-hybrid estimate.

| Instance | MATZOV | ChaLoy21 |
|---|---:|---:|
| Cobalt-769 key | 210.35 | 168.18 |
| Cobalt-769 ciphertext | 204.27 | 164.00 |
| ML-KEM-768 proxy | 196.22 | 155.74 |
| Cobalt-1033 key | 271.60 | 226.35 |
| Cobalt-1033 ciphertext | 269.14 | 224.36 |
| ML-KEM-1024 proxy | 262.23 | 215.37 |

The 1033 runs use GSA, $n = m = q = 1033$, $\mathrm{CBD}(1)$ secrets, and either $\mathrm{CBD}(1)$ key errors or a Gaussian ciphertext-error surrogate with $\sigma = 0.665628$. The comparison uses $n = m = 1024$, $q = 3329$ and $\mathrm{CBD}(2)$ for both distributions. [Estimator revision](https://github.com/isoyuki/lattice-estimator-rs/tree/914380675fd91dc7dfcd3485026812ebf9e1d4d3) · [Reproduce the six runs](cobalt769-rs/tools/estimate_1033.sh)

## Rust

The crate root exposes Cobalt-769. Use `cobalt769::cobalt769d` or `cobalt769::cobalt1033` for the same API with suite-specific key and ciphertext types.

- `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`.
- `PublicKey`, `Ciphertext`, `Seed`, `SharedSecret`, and `SecretKey` are opaque types.
- Secrets are `ZeroizeOnDrop`, and their `Debug` output is `[REDACTED]`.
- `SharedSecret` equality is constant-time.
- All-zero and non-canonical public keys are rejected.
- `decaps` is infallible.
- The default feature is `cli`. Enable `hazmat` for deterministic vectors and certificate inspection.

```rust
use cobalt769::cobalt1033::{Ciphertext, PublicKey, Seed, decaps, encaps, keygen_from_seed};

let seed = Seed::generate()?;
let (public_key, secret_key) = keygen_from_seed(&seed);
let public_key = PublicKey::try_from(public_key.as_bytes().as_slice())?;
let (ciphertext, sent) = encaps(&public_key)?;
let received = decaps(&secret_key, &Ciphertext::try_from(ciphertext.as_bytes().as_slice())?);
assert_eq!(sent, received);
```

## CLI

Select the same suite for key generation, sealing and opening. Omitting `--suite` selects Cobalt-769.

```sh
(cd cobalt769-rs && cargo build --release --locked --offline --all-features --bins)
cli="$PWD/cobalt769-rs/target/release/cobalt769"
"$cli" --suite cobalt769d keygen recipient.pk recipient.seed
"$cli" --suite cobalt769d seal recipient.pk input.bin encrypted.c7
"$cli" --suite cobalt769d open recipient.seed encrypted.c7 recovered.bin
```

The eight-byte envelope magic is `COBALT2\0`, `CB769D2\0` or `CB10332\0` in suite order.

- The header holds the magic, the suite’s KEM ciphertext and a 12-byte base nonce.
- Body: AES-256-GCM-SIV over 64 KiB chunks, streamed.
- Nonce for chunk i: base XOR (000 || i || final).
- AAD for chunk i: header || i || final.

Memory use is about 10 MiB on multi-GiB files. Output is staged, written with mode 0600, and never overwrites an existing file.

| Exit code | Meaning |
|---|---|
| 1 | I/O error |
| 2 | Usage error |
| 3 | Malformed input |
| 4 | Authentication failure |

## C

The C99/C11 FFI is in `cobalt769-ffi/`.

```sh
make -C cobalt769-ffi build
```

This produces `libcobalt769_ffi.so`, `libcobalt769_ffi.a`, and `include/cobalt769.h`.

ABI v1 retains the `cobalt769_` symbols. The other suite prefixes are `cobalt769d_` and `cobalt1033_`, each with its own opaque expanded-key handle. The common ABI version, error strings and secure wipe functions use the original prefix.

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

## Python

The Python SDK is `cobalt769-ffi/python/cobalt769.py`, with a `pyproject.toml`. It is a `ctypes` wrapper over the FFI library and depends only on the standard library.

- Inputs may be `bytes`, `bytearray`, or `memoryview`.
- The ABI version and sizes are checked on import.
- `decaps` may be called concurrently, and `close()` is safe while calls are in flight.
- `keygen_into`, `encaps_into`, and `decaps_into` write into caller-provided buffers.
- `COBALT769_FFI_LIB` overrides the library path.

```sh
PYTHONPATH=cobalt769-ffi/python python3 - <<'PY'
import cobalt769

suite = "cobalt1033"
pk, seed = cobalt769.keygen(suite=suite)
ct, shared = cobalt769.encaps(pk, suite=suite)
with cobalt769.ExpandedKey(seed, suite=suite) as key:
    assert key.decaps(ct) == shared
PY
```

## Performance

AMD EPYC 9B45, CPU 12, rustc 1.95.0, release builds. Native adds `-C target-cpu=native`. Each entry is the median of five run medians. Each run measures 1,000 encapsulations, expanded-key decapsulations and ring products after warmup. Keygen uses 100 keys per run for Cobalt-769 and Cobalt-1033 and five for Cobalt-769D. Each timed round trip checks the recovered secret.

| Suite | Build | Ring multiply (µs) | Keygen (ms) | Encaps (µs) | Decaps (µs) |
|---|---|---:|---:|---:|---:|
| Cobalt-769 | portable | 33.6710 | 2.1399 | 53.3500 | 76.2640 |
| Cobalt-769 | native | 4.4970 | 0.6380 | 17.9460 | 20.8410 |
| Cobalt-769D | portable | 33.7300 | 938.1096 | 60.8565 | 84.6770 |
| Cobalt-769D | native | 4.4870 | 915.7599 | 24.1770 | 27.4810 |
| Cobalt-1033 | portable | 63.7250 | 3.0868 | 96.8150 | 128.4325 |
| Cobalt-1033 | native | 43.2050 | 1.1214 | 63.9560 | 79.0790 |

A separate back-to-back native Cobalt-769 comparison measured 17.977 / 20.631 µs for encaps / decaps on `265f897` and 17.962 / 20.601 µs on the three-suite build (five alternating runs each). Cobalt-769D spends most of keygen evaluating 24,379,392 weight-12 signed forms. Expand its seed once for repeated decapsulation.

Run `cargo run --release --features hazmat --bin bench -- 769d` from `cobalt769-rs/`, substituting `769` or `1033` for the other suites.

## Verification

Four Python reference vectors per suite cover the complete public key, ciphertext, shared secret, 64-byte certificate, and implicit rejection of a noncanonical alias and the zero ciphertext. The four original Cobalt-769 fixtures reproduce byte-for-byte. Rust tests pass in debug and release. The C99 shared and C11 static builds exercise all three suites, and the Python SDK passes all 12 vectors.

The core archive contains zero x86-64 `div` or `idiv` instructions at optimization levels z, s, 2 and 3. Native dudect runs with 10,000 valid and 10,000 mutated ciphertexts per suite measured |t| of 0.2721 (769), 1.0308 (769D) and 1.2540 (1033). The rejection threshold is 4.5.

```sh
cd cobalt769-rs
cargo fmt --check
cargo test --all-features --locked --offline
cargo test --release --all-features --locked --offline
cargo clippy --release --all-targets --all-features --locked --offline -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --all-features --no-deps --locked --offline
tools/check_no_div.sh
make -C ../cobalt769-ffi test
```

## Layout

| Path | Contents |
|---|---|
| `cobalt769-rs/` | Rust core and CLI |
| `cobalt769-ffi/` | C FFI and Python SDK |
| `reference/` | Python reference implementation |
| `SECURITY.md` | Security policy |
| `LICENSE-MIT`, `LICENSE-APACHE` | License texts |

## Agent migration prompt

Paste into a coding agent to integrate Cobalt into an existing repository:

```text
Integrate Cobalt (https://cobalt769.org) into this project's key exchange or file encryption:
1. Run Cobalt locally in-process using the native Rust crate (`cobalt769`), C ABI (`cobalt769.h`), or Python SDK (`cobalt769.py`) — never call a remote HTTP API with seeds or shared secrets.
2. Pick the suite: `cobalt769` (default, 1,739 B, fastest), `cobalt769d` (1,810 B, assumption-free DFR <= 2^-142), or `cobalt1033` (2,431 B, NIST category 5).
3. For production traffic, combine Cobalt with X25519 in a hybrid KDF (HKDF / SHAKE-256 over both shared secrets and the handshake transcript).
4. Expand the 48 B seed once into a `SecretKey` / `ExpandedKey` on long-lived servers instead of re-expanding per request.
5. Validate every incoming public key before encapsulation, zeroize caller-owned secret buffers, never log seeds or shared secrets, and add round-trip, all-zero PK rejection, and 1-bit ciphertext tamper tests.
```

## License

MIT OR Apache-2.0.
