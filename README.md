<p align="center">
  <a href="https://encryption.red">
    <img src="logo/encryption-red.svg" alt="ENCRYPTION.red" width="400" />
  </a>
</p>

<p align="center">
  <a href="https://chony.si">
    <img src="logo/chony-badge.png" alt="Chony Inc" height="24" align="absmiddle" />
  </a>
  &nbsp;A research by <a href="https://chony.si"><strong>Chony Inc</strong></a>
</p>

<p align="center">
  <strong>Cobalt-769 / 769D / 1033 &mdash; Artin&ndash;Schreier Inert Prime-Field PQC</strong><br/>
  <a href="https://cobalt769.org">Website</a> &middot;
  <a href="https://cobalt769.org/cobalt769.pdf">Whitepaper (PDF)</a> &middot;
  <a href="https://cobalt769.org/benchmarks">50 Live Benchmarks</a> &middot;
  <a href="https://cobalt769.org/blog">Process</a> &middot;
  <a href="https://encryption.red">ENCRYPTION.red</a>
</p>

---

# Cobalt

Post-quantum key encapsulation over the Artin–Schreier inert prime fields $\mathbb{F}_Q[x]/(x^Q - x - 1)$, part of the [**ENCRYPTION.red**](https://encryption.red) research program.

Cobalt-769 is **23.5% smaller than ML-KEM-768** (`1,739 B` vs `2,272 B`), **17.9 µs encaps / 20.6 µs decaps** in `#![forbid(unsafe_code)]` safe Rust, with no cyclotomic ring, a number field with no intermediate fields, and zero hardware `div`/`idiv` instructions in the checked artifacts across `opt-level = z, s, 2, 3`. The core is unaudited (see [SECURITY.md](SECURITY.md)).

**This is a new protocol, not a NIST standard.** We openly invite the cryptography community to attack the $p = q$ Artin–Schreier field, audit the code, and break it if you can. [Whitepaper](https://cobalt769.org/cobalt769.pdf) · [How it was built](https://cobalt769.org/blog) · [Security policy](SECURITY.md)

## Install

```sh
curl -fsSL https://cobalt769.org/install.sh | sh
```

Rust: `cargo add cobalt769 --git https://github.com/chai1any/cobalt769`

## Suites

| Suite | $Q$, $Q_2$ | PK + CT | vs ML-KEM | MATZOV / ChaLoy21 | Native Enc / Dec | Portable Enc / Dec | DFR bound |
|---|---:|---:|---|---:|---:|---:|---:|
| **Cobalt-769** | 769, 360 | `922 + 817` = **1,739 B** | −23.5% *(768)* | 204.3 / 164.0 b | **17.9 / 20.6 µs** | 53.4 / 76.3 µs | $\le 2^{-142}$ *(model-dependent, Assump. H; med $2^{-165.2}$)* |
| **Cobalt-769D** | 769, 600 | `922 + 888` = **1,810 B** | −20.3% *(768)* | 197.4 / 156.7 b | **24.2 / 27.5 µs** | 60.9 / 84.7 µs | $\le 2^{-142}$ *(proved in fresh-coins model, no Assump. H)* |
| **Cobalt-1033** | 1033, 448 | `1,293 + 1,138` = **2,431 B** | −22.5% *(1024)* | 269.1 / 224.4 b | **64.0 / 79.1 µs** | 96.8 / 128.4 µs | $\le 2^{-180}$ *(model-dependent, Assump. H; med $2^{-209.1}$)* |

All suites use a 48-byte seed, a 32-byte (256-bit) shared secret, and separate SHAKE-256 domains (`COBALT769/`, `COBALT769D/`, `COBALT1033/`); the transported message is 33 bytes (264 bits of entropy) for 769/769D and 44 bytes for 1033. Estimator numbers come from `lattice-estimator-rs` (`914380675`, GSA) on unstructured LWE/LWR proxy instances: before certificate filtering $f'$ and $g$ have coefficient variance $1/2$ and $f = 1 + 2f'$ has variance $2$ with a mean shift at index 0, so the rows are model-dependent estimates, not exact attack costs on the NTRU instance (ML-KEM-768 is `196.2 / 155.7`, ML-KEM-1024 is `262.2 / 215.4` under the same revision). Timings are medians of 5 runs of 1,000 operations each on AMD EPYC 9B45 (CPU 12, `rustc 1.95.0`).

The Cobalt-769 and Cobalt-1033 DFR figures are **model-dependent certificate bounds** that hold under Assumption H: a joint sub-Gaussian moment bound on $(r, E)$ with proxy $1/2$ per coefficient of $r$ and $Q^2/12$ per scaled rounding error, giving the certificate Gram matrix $6Q_2^2GG^T + Q^2FF^T$ (the dithered suite uses $6Q_2^2GG^T + 3Q^2FF^T$). Zero failures in 100,000 roundtrips only gives a one-sided 95% upper bound of about $3 \times 10^{-5}$ on the failure rate, not $2^{-142}$.

## Math

Three different objects are involved. $R_Q = \mathbb{F}_Q[x]/(x^Q - x - 1)$ is the finite field $\mathbb{F}_{Q^Q}$ ($Q^Q$ elements; Artin–Schreier irreducibility), whose Frobenius $\alpha \mapsto \alpha + 1$ generates a cyclic automorphism group of order $Q$, so every candidate $f$ is invertible. $K = \mathbb{Q}[x]/(x^Q - x - 1)$ is a number field of prime degree $Q$ with $\mathrm{Aut}(K/\mathbb{Q}) = \{1\}$ and no intermediate fields, in which $Q$ is unramified and inert ($\mathrm{disc} \equiv -1 \pmod{Q}$ for $Q \in \{769, 1033\}$). The normal closure of $K$ has Galois group $S_Q$:

$$h = g \cdot f^{-1} \in R_Q, \qquad f = 1 + 2f', \qquad c = \left\lfloor \frac{Q_2}{2Q}\left(2(h \cdot r \bmod Q) + Q \cdot v\right) \right\rceil \bmod Q_2$$

- **Coding:** $[32, 11, 12]$ extended BCH (24 strided blocks for 769; 32 for 1033), decoded in constant time by an exact minimum circular-$L_1$ decoder built on the length-2048 Walsh–Hadamard transform (ties go to the smallest message index).
- **Cobalt-769D:** Replaces deterministic rounding with integer dither $d_i \in \{0,\dots,768\}$ and proves DFR $\le 2^{-142}$ for every accepted key without any rounding-independence assumption, in this model: a fixed accepted key and message, independent uniform coin bytes (random-oracle model for the KEM), $r$ sampled as independent $\mathrm{CBD}_1$, the bound proved for ideal uniform dither and then for the implemented modulo-sampled dither via a $1 + 2^{-12}$ likelihood-ratio correction. Statements for a fixed SHAKE instantiation and in the QROM are separate and not claimed. The certificate sums exact signed weight-12 forms and absolute-entry envelopes for all higher weights.
- **Arithmetic:** Dual 16-bit CRT NTT (`12289`, `18433`) for degree 769, 4,096-point NTT (`998244353`) for 1033, grouped Horner packing with floor-reciprocal split-tree unpacking and an exact canonicality check, self-wiping `keccak::f1600` sponge.

## Usage

**CLI** (64 KiB streaming AES-256-GCM-SIV, ~10 MiB RAM, 547 MB/s; pass `--suite 769d|1033` to switch):

```sh
cobalt769 keygen alice.pk alice.seed
cobalt769 seal alice.pk secret.bin secret.c7
cobalt769 open alice.seed secret.c7 recovered.bin
```

**Rust** (`cobalt769::cobalt769d` and `cobalt769::cobalt1033` expose the same API):

```rust
use cobalt769::{Ciphertext, PublicKey, Seed, decaps, encaps, keygen_from_seed};

let (pk, sk) = keygen_from_seed(&Seed::generate()?);
let (ct, ss1) = encaps(&PublicKey::try_from(pk.as_bytes().as_slice())?)?;
let ss2 = decaps(&sk, &Ciphertext::try_from(ct.as_bytes().as_slice())?);
assert_eq!(ss1, ss2);
```

**Python** (`cobalt769-ffi/python/cobalt769.py`, stdlib-only, `24.4 µs` decaps):

```python
import cobalt769

pk, seed = cobalt769.keygen()
ct, ss1 = cobalt769.encaps(pk)
with cobalt769.ExpandedKey(seed) as sk:
    assert sk.decaps(ct) == ss1
```

**C99 / C11:** See [`cobalt769-ffi/include/cobalt769.h`](cobalt769-ffi/include/cobalt769.h) (ABI v1, checked lengths, `cobalt769_secure_wipe`).

## Verification

- **Tests:** 73/73 Rust tests (`cargo test --manifest-path cobalt769-rs/Cargo.toml --all-features`) pass in debug and release, including inversion specification tests for $1$ and $x$; C99 shared + C11 static + Python SDK pass across all 3 suites; 12/12 byte-exact KATs match `reference/`.
- **Stress & sanitizers:** 100,000 live KEM roundtrips (`50k` 769, `25k` 769D, `25k` 1033) + 10,008 fuzz/boundary inputs under `-fsanitize=address,undefined` — 0 failures and no sanitizer diagnostics observed (harness not yet published).
- **No secret division:** `cobalt769-rs/tools/check_no_div.sh` finds `0` `div`/`idiv` instructions at `opt-level = z, s, 2, 3` in the core archive, the `cobalt769::` code of the CLI, `bench` and `dudect` binaries, and the `cobalt769-ffi` shared library (x86-64). The FFI crate necessarily contains `unsafe` code at the C boundary; only the core forbids it.
- **Timing:** `dudect` (one run per suite, 10,000 valid vs 10,000 single-bit-mutated ciphertexts) on native builds gives $|t| = 0.44$ (`769`), $0.89$ (`769d`), and $1.62$ (`1033`), all under $4.5$. This is a smoke test, not a constant-time proof.

## Credits & License

Created by Chaitanya Mishra ([chaitanya@chony.si](mailto:chaitanya@chony.si)) and Aditya Singh Bhandari (Mony) at [Chony Inc](https://chony.si), built with **Tow**, **Fusion**, and **Dork**. Part of [ENCRYPTION.red](https://encryption.red) ([`chai1any/encryption`](https://github.com/chai1any/encryption)).

Dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
