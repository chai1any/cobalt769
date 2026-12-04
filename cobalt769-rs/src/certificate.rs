//! The per-key decryption-failure certificate.
//!
//! Key generation accepts a candidate `(f, g)` only if an integer bound on
//! its failure probability is small enough. For each code block and each
//! nonzero codeword of weight `w` with support `S`, decoding can move to that
//! codeword only if the noise on `S` sums to at least `w` times a quarter of
//! the modulus. Under the sub-Gaussian noise model of the specification that
//! has probability at most `2^w exp(-6 w^2 UNIT^2 / L_S)`, where `L_S` is a
//! sum of absolute entries of the Gram matrices of `f` and `g`. The
//! certificate is the sum of these terms over all blocks and codewords,
//! rounded up in fixed point with 448 fractional bits: the failure
//! probability of the key is at most `C / 2^448`.
//!
//! Only integers appear, so every implementation computes the same `C`. The
//! schedule of operations is the same for every candidate: quotients use a
//! restoring division, and table lookups scan the whole table.
use super::{
    N, Poly, Q, Q2,
    bch::{BLOCKS, LABEL, LENGTH, SIGN, WORDS, word},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Fractional bits of the certificate: terms are multiples of `2^-448`.
const SCALE_BITS: u32 = 448;
/// A key is acceptable if its bound is at most `2^-ACCEPT_BITS`.
const ACCEPT_BITS: u32 = super::CERT_BITS;
/// Terms below `2^-CAP_BITS` are rounded up to it.
const CAP_BITS: u64 = 384;
/// Exponents are kept in steps of `1 / FRAC` bits.
const FRAC: u64 = 16;
/// `floor(2^16 / ln 2)`, which converts a natural exponent to bits, rounding
/// down.
const INV_LN2_Q16: u64 = 94548;
// 94548 / 65536 < 1 / ln 2, since ln 2 < 0.6931472.
const _: () = assert!(INV_LN2_Q16 * 6_931_472 < 65536 * 10_000_000);

/// The integer `C` of a failure bound `C / 2^448`, in little-endian limbs.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Certificate([u64; 8]);

impl Certificate {
    /// The bound as a 512-bit little-endian integer.
    #[cfg(feature = "hazmat")]
    pub(crate) fn to_le_bytes(&self) -> [u8; 64] {
        std::array::from_fn(|i| (self.0[i / 8] >> (8 * (i % 8))) as u8)
    }

    /// Whether the scaled numerator is at most `2^(448 - ACCEPT_BITS)`.
    pub(crate) fn acceptable(&self) -> bool {
        const LIMIT: u32 = SCALE_BITS - ACCEPT_BITS;
        const LIMB: usize = (LIMIT / 64) as usize;
        const TOP: u64 = 1 << (LIMIT % 64);
        let high = self.0[LIMB + 1..].iter().fold(0, |x, y| x | y);
        let low = self.0[..LIMB].iter().fold(0, |x, y| x | y);
        (high == 0) & ((self.0[LIMB] < TOP) | ((self.0[LIMB] == TOP) & (low == 0)))
    }
}

/// `POW[j]` is `floor(2^(64 - j/16)) + 1`, an upper bound computed as the
/// reference does, by eight integer square roots followed by +1. Entry zero stands for `2^64 + 1`: it holds the low limb and
/// the high bit is treated separately below. The `power_table` test checks
/// every entry.
pub(crate) const POW: [u64; FRAC as usize] = [
    1,
    17664662643191237677,
    16915738899553466671,
    16198567065652879634,
    15511800964685064949,
    14854151493325717732,
    14224384202002324190,
    13621316977754388159,
    13043817825332782213,
    12490802742373206727,
    11961233684655323371,
    11454116617628225966,
    10968499650544839024,
    10503471249702896439,
    10058158527438640871,
    9631725603661576981,
];
/// Hamming weight of every codeword.
static WEIGHT: [u64; WORDS] = {
    let mut a = [0; WORDS];
    let mut m = 0;
    while m < WORDS {
        a[m] = word(m as u32).count_ones() as u64;
        m += 1;
    }
    a
};
/// Adds `value` at a public label with the three low index bits already
/// transformed, so [`wht`] only runs the stages of width eight and above.
fn spread(a: &mut [i64; WORDS], label: usize, value: i64) {
    for (x, &sign) in a[label & !7..][..8].iter_mut().zip(&SIGN[label & 7]) {
        let sign = i64::from(sign);
        *x += (value ^ sign) - sign;
    }
}

/// The remaining stages of an in-place Walsh-Hadamard transform.
///
/// The opaque chunk pointer is a performance hint only, with no security
/// role: it keeps the vectoriser on the inner loop, where across chunks it
/// would use gathers and scatters.
fn wht(a: &mut [i64; WORDS]) {
    let mut h = 8;
    while h < WORDS {
        for chunk in a.chunks_exact_mut(2 * h) {
            let (lo, hi) = std::hint::black_box(chunk).split_at_mut(h);
            for (x, y) in lo.iter_mut().zip(hi) {
                let (a, b) = (*x, *y);
                *x = a + b;
                *y = a - b;
            }
        }
        h *= 2;
    }
}
/// Quotients computed side by side.
const BATCH: usize = 64;
/// Saturation value of a quotient. Larger exponents are beyond [`CAP_BITS`].
const QUOTIENT_CAP: u64 = 1 << 26;

/// `min(n / d, 2^26)` by restoring division for a batch. The public
/// numerators are below `2^63` and a zero denominator saturates. The quotient
/// reaches `2^27` exactly when `n >> 27 >= d`. Otherwise the 36 leading
/// rounds of the 63-round division leave the remainder `n >> 27` and a zero
/// quotient, so only the last 27 rounds run.
fn quotients(n: &[u64; BATCH], d: &[u64; BATCH], r: &mut [u64; BATCH], q: &mut [u64; BATCH]) {
    for i in 0..BATCH {
        r[i] = n[i] >> 27;
        q[i] = 0;
    }
    for bit in (0..27).rev() {
        for i in 0..BATCH {
            let t = (r[i] << 1) | ((n[i] >> bit) & 1);
            let ge = (t >= d[i]) as u64;
            r[i] = t.wrapping_sub(d[i] & 0u64.wrapping_sub(ge));
            q[i] = (q[i] << 1) | ge;
        }
    }
    for i in 0..BATCH {
        let saturated = 0u64.wrapping_sub(((n[i] >> 27) >= d[i]) as u64);
        q[i] = (q[i] | (QUOTIENT_CAP & saturated)).min(QUOTIENT_CAP);
    }
}
/// Per-limb sums of the terms, kept as 32-bit halves. Fewer than `2^32`
/// terms keeps every half sum exact.
#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct Sums {
    lo: [u64; 8],
    hi: [u64; 8],
}
impl Sums {
    /// Term `m` adds `POW[k % 16] << (384 - k / 16)`, where entry zero stands
    /// for `2^64 + 1`. Index zero is skipped. Every term visits all 16
    /// constants and all eight limbs.
    fn add(&mut self, k: &[u64; WORDS]) {
        let mut low = Zeroizing::new([0u64; WORDS]);
        for (frac, &v) in POW.iter().enumerate() {
            for (x, &k) in low.iter_mut().zip(k) {
                *x |= v & 0u64.wrapping_sub((k % FRAC == frac as u64) as u64);
            }
        }
        let mut a = Zeroizing::new([0u64; WORDS]);
        let mut b = Zeroizing::new([0u64; WORDS]);
        let mut limb = Zeroizing::new([0u64; WORDS]);
        for m in 0..WORDS {
            let shift = CAP_BITS - k[m] / FRAC;
            let s = (shift % 64) as u32;
            a[m] = low[m] << s;
            b[m] = (low[m].rotate_left(s) & ((1u64 << s) - 1))
                | ((k[m].is_multiple_of(FRAC) as u64) << s);
            limb[m] = shift / 64;
        }
        (a[0], b[0]) = (0, 0);
        for i in 0..8 {
            let (mut lo, mut hi) = (0, 0);
            for m in 0..WORDS {
                let part = (a[m] & 0u64.wrapping_sub((limb[m] == i as u64) as u64))
                    | (b[m] & 0u64.wrapping_sub((limb[m] + 1 == i as u64) as u64));
                lo += part & 0xffff_ffff;
                hi += part >> 32;
            }
            self.lo[i] += lo;
            self.hi[i] += hi;
        }
    }

    /// The sum of all terms with the carries between limbs resolved.
    fn total(&self) -> Certificate {
        let mut total = Certificate([0; 8]);
        let mut carry = 0u128;
        for (i, t) in total.0.iter_mut().enumerate() {
            carry += u128::from(self.lo[i]) + (u128::from(self.hi[i]) << 32);
            *t = carry as u64;
            carry >>= 64;
        }
        total
    }
}
/// Gram matrices of the multiplication-by-`a` rows of every block.
//
// Row j of block b lists a's contribution to coefficient i = b + BLOCKS*j:
// a[(i-l) mod N] in column l, plus the fold term a[(i-1-l) mod N] from
// column i onward when i >= 1. With lag = hi - lo and cyclic indices, the
// product of rows lo <= hi is
//   sum_u a[u]a[u-lag] + [lo>=1] sum_{u>=lo} a[u]a[u+lag+1]
//   + [hi>=1] sum_{u>=hi} a[u]a[u-lag+1] + [lo>=1] sum_{u>=hi} a[u]a[u-lag].
// Three suffix sums per lag give every block's products at public indices.
// Entry (b*32 + i)*32 + j holds rows i >= j of block b.
pub(crate) fn gram(a: &Poly) -> Zeroizing<Vec<i32>> {
    // Three copies of a, so that cyclic indices become offsets.
    let mut ext = Zeroizing::new([0i32; 3 * N]);
    let (first, rest) = ext.split_at_mut(N);
    let (second, third) = rest.split_at_mut(N);
    first.copy_from_slice(a);
    second.copy_from_slice(a);
    third.copy_from_slice(a);
    let mut out = Zeroizing::new(vec![0i32; BLOCKS * LENGTH * LENGTH]);
    let mut sums = Zeroizing::new([[0i32; N]; 3]);
    for d in 0..LENGTH {
        let lag = BLOCKS * d;
        for (sums, shift) in sums.iter_mut().zip([N + lag + 1, N - lag + 1, N - lag]) {
            let mut acc = 0;
            for ((s, &x), &y) in sums.iter_mut().zip(a).zip(&ext[shift..]).rev() {
                acc += x * y;
                *s = acc;
            }
        }
        let [up, down1, down0] = &*sums;
        for b in 0..BLOCKS {
            for j in 0..LENGTH - d {
                let (lo, hi) = (b + BLOCKS * j, b + BLOCKS * (j + d));
                let mut v = down0[0];
                if lo >= 1 {
                    v += up[lo] + down0[hi];
                }
                if hi >= 1 {
                    v += down1[hi];
                }
                out[(b * LENGTH + j + d) * LENGTH + j] = v;
            }
        }
    }
    out
}
/// The failure certificate of the candidate key `(f, g)`.
pub(crate) fn certificate(f: &Poly, g: &Poly) -> Certificate {
    /// A quarter of the modulus in the units of the noise, `Q * Q2 / 4`.
    const UNIT: u64 = (Q * Q2 / 4) as u64;
    let mut sums = Sums::default();
    let mut va = Zeroizing::new([0i64; WORDS]);
    let mut vb = Zeroizing::new([0i64; WORDS]);
    let mut k = Zeroizing::new([0u64; WORDS]);
    let mut work = Zeroizing::new([[0u64; BATCH]; 4]);
    let (gf, gg) = (gram(f), gram(g));
    for b in 0..BLOCKS {
        va.fill(0);
        vb.fill(0);
        let mut sum = 0;
        for (i, &li) in LABEL.iter().enumerate() {
            for (j, &lj) in LABEL[..=i].iter().enumerate() {
                let at = (b * LENGTH + i) * LENGTH + j;
                let value = (i64::from(6 * Q2 * Q2) * i64::from(gg[at])
                    + i64::from(Q * Q) * i64::from(gf[at]))
                .abs();
                let twice = value << ((i != j) as u32);
                spread(&mut va, li, value);
                spread(&mut vb, li ^ lj, twice);
                sum += twice;
                if i != j {
                    spread(&mut va, lj, value);
                }
            }
        }
        wht(&mut va);
        wht(&mut vb);
        for (m, k) in k.chunks_exact_mut(BATCH).enumerate() {
            let [n, d, r, q] = &mut *work;
            let w: &[u64; BATCH] = WEIGHT[m * BATCH..][..BATCH].try_into().unwrap();
            for i in 0..BATCH {
                let x = m * BATCH + i;
                // Four times the quadratic form c^T A c of the codeword
                // indicator c, so the shift is exact.
                let fourfold = sum - 2 * va[x] + vb[x];
                debug_assert!(fourfold >= 0 && fourfold % 4 == 0);
                d[i] = (fourfold >> 2) as u64;
                n[i] = (6 * w[i] * w[i] * UNIT * UNIT) << 16;
            }
            quotients(n, d, r, q);
            for i in 0..BATCH {
                // A lower bound on -log2 of the term in units of 2^-16
                // bits, then rounded down to steps of 1 / FRAC bits.
                let bits = ((q[i] * INV_LN2_Q16) >> 16).saturating_sub(w[i] << 16);
                k[i] = (bits >> 12).min(CAP_BITS * FRAC);
            }
        }
        sums.add(&k);
    }
    sums.total()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `v^16` as a little-endian integer of 1024 bits.
    fn pow16(v: u64) -> [u64; 16] {
        let mut acc = [0u64; 16];
        acc[0] = 1;
        for _ in 0..16 {
            let mut carry = 0u128;
            for limb in acc.iter_mut() {
                carry += u128::from(*limb) * u128::from(v);
                *limb = carry as u64;
                carry >>= 64;
            }
            assert_eq!(carry, 0);
        }
        acc
    }

    /// Whether `x >= 2^bit`.
    fn reaches(x: &[u64; 16], bit: usize) -> bool {
        x[bit / 64] >> (bit % 64) != 0 || x[bit / 64 + 1..].iter().any(|&limb| limb != 0)
    }

    #[test]
    fn power_table() {
        // POW[j] - 1 = floor(2^(64 - j/16)), so that POW[j] > 2^(64 - j/16):
        // (POW[j] - 1)^16 <= 2^(1024 - j) < POW[j]^16, and the lower bound is
        // not an exact power.
        for (j, &v) in POW.iter().enumerate().skip(1) {
            let below = pow16(v - 1);
            assert!(!reaches(&below, 1024 - j), "entry {j}");
            assert!(reaches(&pow16(v), 1024 - j), "entry {j}");
        }
        assert_eq!(POW[0], 1);
    }

    #[test]
    fn acceptance_limit() {
        let mut limit = [0u64; 8];
        const INDEX: usize = ((SCALE_BITS - ACCEPT_BITS) / 64) as usize;
        limit[INDEX] = 1 << ((SCALE_BITS - ACCEPT_BITS) % 64);
        assert!(Certificate(limit).acceptable());
        limit[0] = 1;
        assert!(!Certificate(limit).acceptable());
        limit[0] = 0;
        limit[INDEX + 1] = 1;
        assert!(!Certificate(limit).acceptable());
        limit[INDEX + 1] = 0;
        limit[INDEX] -= 1;
        limit[..INDEX].fill(u64::MAX);
        assert!(Certificate(limit).acceptable());
    }
}
