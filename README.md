# Cobalt-769

Cobalt-769 is a post-quantum key encapsulation mechanism over the ring F_769[x]/(x^769 − x − 1).

**Status: research preview.** Cobalt-769 is a new design. It has not been audited and is not a NIST standard. Do not use it to protect irreplaceable production secrets without independent cryptanalysis. See [SECURITY.md](SECURITY.md).

## Parameters

| | |
|---|---|
| Ring | F_769[x]/(x^769 − x − 1) |
| Modulus | Q = 769, Q2 = 360 |

The polynomial x^769 − x − 1 is an Artin-Schreier polynomial, irreducible, with p = q = 769 prime. For the number field K it defines:

- disc = −1 mod 769 inert
- Gal(K/Q) = S_769
- Aut(K/Q) = {1}
- K has no proper subfields

## Sizes

| Object | Bytes |
|---|---|
| Public key | 922 |
| Ciphertext | 817 |
| Seed | 48 (384-bit) |
| Shared secret | 32 |

Public key plus ciphertext is 1,739 B. ML-KEM-768 uses 2,272 B (1,184 + 1,088), so Cobalt-769 is 533 B (23.5%) smaller.

## Construction

- **Coding.** The 264-bit (33 B) message is encoded as 24 strided blocks of the [32, 11, 12] extended BCH code across 768 coefficients. Coefficient 768 is unused. Decoding is maximum-likelihood, using a constant-time length-2048 Walsh-Hadamard transform.
- **Multiplication.** Dual 16-bit CRT NTT with primes 12289 and 18433.
- **Packing.** 5-level Barrett remainder tree.
- **Hashing.** SHAKE-256 with domain prefix `COBALT769/`, on a self-wiping `keccak::f1600` sponge.

## Decryption failure rate

Each key carries an integer WHT certificate bounding the failure rate at ≤ 2^-142. The median is 2^-165.2.

These figures use a heuristic rounding-independence model. This is the same convention as the ~2^-164.8 figure for ML-KEM-768.

## Security estimates

Estimates come from lattice-estimator-rs at commit 914380675, under the GSA, using an unstructured LWE/NTRU proxy.

| | MATZOV classical | ChaLoy21 quantum |
|---|---|---|
| Cobalt-769 | 204.27 b | 164.00 b |
| Cobalt-769 (key) | 210.35 b | 168.18 b |
| ML-KEM-768 | 196.22 b | 155.74 b |

## Rust

The core crate is in `cobalt769-rs/`.

- `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`.
- `PublicKey`, `Ciphertext`, `Seed`, `SharedSecret`, and `SecretKey` are opaque `#[repr(transparent)]` types.
- Secrets are `ZeroizeOnDrop`, and their `Debug` output is `[REDACTED]`.
- `SharedSecret` equality is constant-time.
- All-zero and non-canonical public keys are rejected.
- `decaps` is infallible.
- Optional features: `cli` (default) and `hazmat`.

```rust
use cobalt769::{Ciphertext, PublicKey, Seed, decaps, encaps, keygen_from_seed};

let seed = Seed::generate()?;
let (public_key, secret_key) = keygen_from_seed(&seed);
let public_key = PublicKey::try_from(public_key.as_bytes().as_slice())?;
let (ciphertext, sent) = encaps(&public_key)?;
let received = decaps(&secret_key, &Ciphertext::try_from(ciphertext.as_bytes().as_slice())?);
assert_eq!(sent, received);
```

## CLI

The `cobalt769` binary encrypts files to a public key.

```sh
(cd cobalt769-rs && cargo build --release --locked --offline --all-features --bins)
cli="$PWD/cobalt769-rs/target/release/cobalt769"
"$cli" keygen recipient.pk recipient.seed
"$cli" seal recipient.pk input.bin encrypted.c7
"$cli" open recipient.seed encrypted.c7 recovered.bin
```

File format:

- Header: `COBALT2\0`, then the 817 B KEM ciphertext, then a 12 B base nonce.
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

ABI v1 exports:

- `cobalt769_abi_version`
- `cobalt769_expand_checked`
- `cobalt769_decaps_expanded_checked`
- `cobalt769_expanded_key_free`
- `cobalt769_decaps_from_seed`
- `cobalt769_secure_wipe`
- `cobalt769_strerror`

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

pk, seed = cobalt769.keygen()
ct, shared = cobalt769.encaps(pk)
with cobalt769.ExpandedKey(seed) as key:
    assert key.decaps(ct) == shared
PY
```

## Performance

Measured on an AMD EPYC 9B45, CPU 12, with rustc 1.95.0 and CPython 3.13.5. Each figure is the median of 5 run medians. "Native" means `-C target-cpu=native`.

| Operation | Iterations/run | Portable | Native |
|---|---|---|---|
| Rust encaps | 1,000 | 53.27 µs | 17.94 µs |
| Rust decaps (expanded key) | 1,000 | 76.06 µs | 20.59 µs |
| Rust NTT ring multiplication | 1,000 | 33.53 µs | 4.49 µs |
| Rust keygen | 100 | 2,116.45 µs | 642.96 µs |
| Python decaps (expanded key) | 500 | 79.7 µs | 24.0 µs |

CLI throughput on the same machine is about 547 MB/s.

## Verification

- **Tests.** 41/41 Rust tests pass in debug and release. The C FFI is tested as a C99 shared build and a C11 static build. The Python SDK tests pass, including 4/4 KATs. `reference/cobalt769.py` passes 50 roundtrips.
- **Division instructions.** `cobalt769-rs/tools/check_no_div.sh` finds 0 `div`/`idiv` instructions in the core archive. It checks opt-levels z, s, 2, and 3 for portable builds, and z and 3 for native builds.
- **Timing.** `dudect`, 3 runs of 20k samples on a native build, gives |t| = 0.311, 1.093, and 0.868. The threshold is 4.5.

## Layout

| Path | Contents |
|---|---|
| `cobalt769-rs/` | Rust core and CLI |
| `cobalt769-ffi/` | C FFI and Python SDK |
| `reference/` | Python reference implementation |
| `SECURITY.md` | Security policy |
| `LICENSE-MIT`, `LICENSE-APACHE` | License texts |

## License

MIT OR Apache-2.0.
