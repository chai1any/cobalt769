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

Cobalt-769 is **23.5% smaller than ML-KEM-768** (`1,739 B` vs `2,272 B`), **17.9 µs encaps / 20.6 µs decaps** in `#![forbid(unsafe_code)]` safe Rust, with zero cyclotomics, zero proper subfields, and zero hardware `div`/`idiv` instructions across `opt-level = z, s, 2, 3`.

**This is a new protocol, not a NIST standard.** We openly invite the cryptography community to attack the $p = q$ Artin–Schreier field, audit the code, and break it if you can. [Whitepaper](https://cobalt769.org/cobalt769.pdf) · [How it was built](https://cobalt769.org/blog) · [Security policy](SECURITY.md)

## Install

```sh
curl -fsSL https://cobalt769.org/install.sh | sh
```

Rust: `cargo add cobalt769 --git https://github.com/chai1any/cobalt769`

## Suites

| Suite | $Q$, $Q_2$ | PK + CT | vs ML-KEM | MATZOV / ChaLoy21 | Native Enc / Dec | Portable Enc / Dec | DFR bound |
|---|---:|---:|---|---:|---:|---:|---:|
| **Cobalt-769** | 769, 360 | `922 + 817` = **1,739 B** | −23.5% *(768)* | 204.3 / 164.0 b | **17.9 / 20.6 µs** | 53.4 / 76.3 µs | $\le 2^{-142}$ *(med $2^{-165.2}$)* |
| **Cobalt-769D** | 769, 600 | `922 + 888` = **1,810 B** | −20.3% *(768)* | 197.4 / 156.7 b | **24.2 / 27.5 µs** | 60.9 / 84.7 µs | $\le 2^{-142}$ *(provable, no Assump. H)* |
| **Cobalt-1033** | 1033, 448 | `1,293 + 1,138` = **2,431 B** | −22.5% *(1024)* | 269.1 / 224.4 b | **64.0 / 79.1 µs** | 96.8 / 128.4 µs | $\le 2^{-180}$ *(med $2^{-209.1}$)* |

All suites use a 48-byte seed, a 32-byte shared secret, and separate SHAKE-256 domains (`COBALT769/`, `COBALT769D/`, `COBALT1033/`). Estimator numbers come from `lattice-estimator-rs` (`914380675`, GSA, unstructured LWE proxy; ML-KEM-768 is `196.2 / 155.7`, ML-KEM-1024 is `262.2 / 215.4`). Timings are medians of 5 runs on AMD EPYC 9B45 (CPU 12, `rustc 1.95.0`).

## Math

Over $R_Q = \mathbb{F}_Q[x]/(x^Q - x - 1)$ with prime $Q$, Artin–Schreier guarantees irreducibility, $\mathrm{disc}(x^Q - x - 1) \equiv -1 \pmod{Q}$ (inert), $\mathrm{Gal}(K/\mathbb{Q}) = S_Q$, and $\mathrm{Aut}(K/\mathbb{Q}) = \{1\}$:

$$h = g \cdot f^{-1} \in R_Q, \qquad f = 1 + 2f', \qquad c = \left\lfloor \frac{Q_2}{2Q}\left(2(h \cdot r \bmod Q) + Q \cdot v\right) \right\rceil \bmod Q_2$$

- **Coding:** $[32, 11, 12]$ extended BCH (24 strided blocks for 769; 32 for 1033), decoded in constant time by a length-2048 Walsh–Hadamard transform.
- **Cobalt-769D:** Replaces deterministic rounding with uniform integer dither $d_i \in \{0,\dots,768\}$, proving DFR $\le 2^{-142}$ per accepted key via Hoeffding's lemma + the tower property without any rounding-independence assumption.
- **Arithmetic:** Dual 16-bit CRT NTT (`12289`, `18433`) for degree 769, 4,096-point NTT (`998244353`) for 1033, 5-level Barrett remainder-tree packing, self-wiping `keccak::f1600` sponge.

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

- **Tests:** 69/69 Rust tests pass in debug and release; C99 shared + C11 static + Python SDK pass across all 3 suites; 12/12 byte-exact KATs match `reference/`.
- **Stress & sanitizers:** 100,000 live KEM roundtrips (`50k` 769, `25k` 769D, `25k` 1033) + 10,008 fuzz/boundary inputs under `-fsanitize=address,undefined` — 0 failures, 0 leaks, 0 UB.
- **No secret division:** `cobalt769-rs/tools/check_no_div.sh` finds `0` `div`/`idiv` instructions in the core archive at `opt-level = z, s, 2, 3`.
- **Timing:** `dudect` on native builds gives $|t| = 0.44$ (`769`), $0.89$ (`769d`), and $1.62$ (`1033`), all under $4.5$.

## Credits & License

Created by Chaitanya Mishra ([chaitanya@chony.si](mailto:chaitanya@chony.si)) and Aditya Singh Bhandari (Mony) at [Chony Inc](https://chony.si), built with **Tow**, **Fusion**, and **Dork**. Part of [ENCRYPTION.red](https://encryption.red) ([`chai1any/encryption`](https://github.com/chai1any/encryption)).

Dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
