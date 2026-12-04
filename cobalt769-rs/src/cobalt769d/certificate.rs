//! Hoeffding certificate for a fixed key and message under uniform encryption
//! bytes. The Gram form uses the conditional dither interval of width Q.
//! Every weight-12 support uses all 2^11 signed forms up to global negation.
//! Other weights use the sum of absolute Gram entries and the sign union.

use super::{
    Poly, Q, Q2,
    bch::{BLOCKS, LENGTH, WORDS, word},
};
use crate::certificate::{POW, gram};
use subtle::{Choice, ConditionallySelectable};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const UNIT: u64 = (Q * Q2 / 4) as u64;
const CAP: u64 = 384;
const _: () = assert!((6 * 32 * 32 * UNIT * UNIT) << 16 < 1 << 63);

/// Little-endian numerator of the probability bound with denominator 2^448.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct Certificate([u64; 8]);

impl Certificate {
    pub(super) fn acceptable(&self) -> bool {
        // 448 - 142 = 306 = 4*64 + 50.
        let high = self.0[5] | self.0[6] | self.0[7];
        let low = self.0[0] | self.0[1] | self.0[2] | self.0[3];
        let limit = 1 << 50;
        (high == 0) & ((self.0[4] < limit) | ((self.0[4] == limit) & (low == 0)))
    }

    #[cfg(feature = "hazmat")]
    pub(super) fn to_le_bytes(&self) -> [u8; 64] {
        std::array::from_fn(|i| (self.0[i / 8] >> (8 * (i % 8))) as u8)
    }
}

/// floor(n/d), saturated at 2^26 (already beyond the exponent cap). Both
/// n and d are positive. Normalize d to y in [1/2, 1) and round y upwards
/// to a Q32 value. In Q31, 3-2y approximates 1/y with relative error <= 1/8.
/// The Newton step x(2-yx) squares that error. Rounding the inner product
/// up and the outer product down gives a lower estimate after the first
/// step. Each step adds at most 3/2^31 to the relative error. Four steps,
/// including the initial rounding of y, leave error < 6/2^31. Below the
/// saturation point one final remainder comparison recovers the exact floor.
#[inline]
fn quotient(n: u64, d: u64) -> u64 {
    const LIMIT: u64 = 1 << 26;
    let zeros = d.leading_zeros();
    let y = ((d << zeros) >> 32) + 1;
    let mut x = (3 << 31) - y;
    for _ in 0..4 {
        let product = (x * y + u64::from(u32::MAX)) >> 32;
        x = (x * ((1u64 << 32) - product)) >> 31;
    }
    let q = ((u128::from(n) * u128::from(x)) >> (95 - zeros)) as u64;
    // Compare using q*d before saturation. It is <= n by construction.
    let corrected = q + u64::from(n - q * d >= d);
    u64::conditional_select(&corrected, &LIMIT, Choice::from((corrected > LIMIT) as u8))
}

/// floor of the negative binary logarithm, in sixteenths of a bit.
#[inline]
fn exponent(n: u64, d: u64, union_bits: u64) -> u64 {
    let bits = (quotient(n, d) * 94548) >> 28;
    let union = union_bits * 16;
    let k = u64::conditional_select(
        &bits.wrapping_sub(union),
        &0,
        Choice::from((bits < union) as u8),
    );
    u64::conditional_select(&k, &(CAP * 16), Choice::from((k > CAP * 16) as u8))
}

/// Eight byte slices of POW. A pair of register shifts selects a byte from
/// either half without using the secret exponent as a table address.
const POW_BYTES: [[u64; 2]; 8] = {
    let mut out = [[0; 2]; 8];
    let mut i = 0;
    while i < 16 {
        let mut byte = 0;
        while byte < 8 {
            out[byte][i / 8] |= ((POW[i] >> (8 * byte)) & 255) << (8 * (i % 8));
            byte += 1;
        }
        i += 1;
    }
    out
};

/// Split each limb into 32-bit partial sums. The 48,796,008 terms fit
/// even when every addition goes into the same limb.
#[derive(Default, Zeroize, ZeroizeOnDrop)]
struct Sum {
    lo: [u64; 8],
    hi: [u64; 8],
}

impl Sum {
    #[inline]
    fn add(&mut self, k: u64, multiplicity: u64) {
        // All table and accumulator addresses are public. POW[0] represents
        // a 65-bit value, with its high bit supplied separately below.
        let frac = k % 16;
        let half = Choice::from((frac >> 3) as u8);
        let select = 8 * (frac & 7);
        let mut v = 0;
        for (i, pair) in POW_BYTES.iter().enumerate() {
            let packed = u64::conditional_select(&pair[0], &pair[1], half);
            v |= ((packed >> select) & 255) << (8 * i);
        }
        let shift = CAP - k / 16;
        let s = (shift & 63) as u32;
        let limb = shift >> 6;
        let a = v << s;
        let b = (v.rotate_left(s) & ((1u64 << s) - 1)) | (u64::from(frac == 0) << s);
        // Shift the two-limb value by 0..6 whole limbs with a fixed sequence
        // of conditional shifts. Choice keeps the selections opaque to LLVM.
        let mut terms = [a, b, 0, 0, 0, 0, 0, 0];
        for (j, distance) in [1, 2, 4].into_iter().enumerate() {
            let move_limb = Choice::from(((limb >> j) & 1) as u8);
            for i in (distance..8).rev() {
                terms[i] = u64::conditional_select(&terms[i], &terms[i - distance], move_limb);
            }
            for part in &mut terms[..distance] {
                part.conditional_assign(&0, move_limb);
            }
        }
        for (i, part) in terms.into_iter().enumerate() {
            self.lo[i] += (part & 0xffff_ffff) * multiplicity;
            self.hi[i] += (part >> 32) * multiplicity;
        }
    }

    fn finish(&self) -> Certificate {
        let mut limbs = Zeroizing::new([0u64; 9]);
        let mut carry = 0u128;
        for (i, v) in limbs[..8].iter_mut().enumerate() {
            carry += u128::from(self.lo[i]) + (u128::from(self.hi[i]) << 32);
            *v = carry as u64;
            carry >>= 64;
        }
        // Fixed-length 32-bit dither words have maximum likelihood ratio
        // (1+Q/2^32)^769 < 1+2^-12. Return C + floor(C/4096) + 1.
        let mut certificate = Certificate([0; 8]);
        carry = 1;
        for (i, v) in certificate.0.iter_mut().enumerate() {
            let shifted = (limbs[i] >> 12) | (limbs[i + 1] << 52);
            carry += u128::from(limbs[i]) + u128::from(shifted);
            *v = carry as u64;
            carry >>= 64;
        }
        certificate
    }
}

type Matrix = [[i64; LENGTH]; LENGTH];

fn sign_wht(values: &mut [i64; WORDS]) {
    let mut stride = 1;
    while stride < WORDS {
        for block in values.chunks_exact_mut(2 * stride) {
            let (lo, hi) = block.split_at_mut(stride);
            for (a, b) in lo.iter_mut().zip(hi) {
                (*a, *b) = (*a + *b, *a - *b);
            }
        }
        stride *= 2;
    }
}

fn add_signed(sum: &mut Sum, matrix: &Matrix, support: &[usize], forms: &mut [i64; WORDS]) {
    let label = |i: usize| (1usize << i) & (WORDS - 1);
    forms.fill(0);
    for (i, &row) in support.iter().enumerate() {
        forms[0] += matrix[row][row];
        for (j, &col) in support[..i].iter().enumerate() {
            // The twelfth sign is fixed positive. Its character label is 0.
            forms[label(i) ^ label(j)] += 2 * matrix[row][col];
        }
    }
    sign_wht(forms);
    const NUMERATOR: u64 = (6 * 12 * 12 * UNIT * UNIT) << 16;
    for &den in forms.iter() {
        // Mf is I mod 2, so den >= 12 * 3 * Q^2 for every sign assignment.
        sum.add(exponent(NUMERATOR, den as u64, 0), 2);
    }
}

pub(super) fn certificate(f: &Poly, g: &Poly) -> Certificate {
    let (gf, gg) = (gram(f), gram(g));
    let mut sum = Sum::default();
    let mut matrix = Zeroizing::new([[0i64; LENGTH]; LENGTH]);
    let mut forms = Zeroizing::new([0i64; WORDS]);
    for b in 0..BLOCKS {
        for i in 0..LENGTH {
            for j in 0..=i {
                let at = (b * LENGTH + i) * LENGTH + j;
                matrix[i][j] = i64::from(6 * Q2 * Q2) * i64::from(gg[at])
                    + i64::from(3 * Q * Q) * i64::from(gf[at]);
            }
        }
        for m in 1..WORDS {
            let mut remaining = word(m as u32);
            let weight = remaining.count_ones() as usize;
            let mut support = [0; LENGTH];
            for row in &mut support[..weight] {
                *row = remaining.trailing_zeros() as usize;
                remaining &= remaining - 1;
            }
            let support = &support[..weight];
            if weight == 12 {
                add_signed(&mut sum, &matrix, support, &mut forms);
            } else {
                // Higher weights use the absolute-entry support bound.
                let mut den = 0;
                for (i, &row) in support.iter().enumerate() {
                    den += matrix[row][row].unsigned_abs();
                    for &col in &support[..i] {
                        den += 2 * matrix[row][col].unsigned_abs();
                    }
                }
                let w = weight as u64;
                sum.add(exponent((6 * w * w * UNIT * UNIT) << 16, den, w), 1);
            }
        }
    }
    sum.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn division_matches_at_quotient_boundaries() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for w in [12u64, 16, 20, 32] {
            let n = (6 * w * w * UNIT * UNIT) << 16;
            for i in 1..100_000u64 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let q = 1 + (state >> 37);
                for d in [n / q, n / q + 1, (state >> (i % 42)).max(1)] {
                    assert_eq!(quotient(n, d), (n / d).min(1 << 26));
                }
            }
        }
    }
}
