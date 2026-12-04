//! Division-free arithmetic on secret values.
//!
//! Every quotient and remainder of a secret-dependent value goes through one
//! of these helpers. Each multiplies by a precomputed reciprocal, shifts, and
//! applies one masked correction, so no build profile can lower it to a
//! variable-time `div` instruction (the KyberSlash class of leaks). The
//! reciprocals themselves are public constants evaluated at compile time.

use crate::{Q, Q2};

/// Shift of the signed Barrett reciprocals.
const SHIFT: u32 = 40;
/// Bound on the magnitude of every input to [`mod_q`] and [`mod_q2`].
const RANGE: i32 = 1 << 30;

/// `floor(2^40 / m) + 1`, which makes the quotient estimate exact for every
/// non-negative input below `2^40 / m`.
const fn reciprocal(m: i32) -> i64 {
    (1 << SHIFT) / m as i64 + 1
}

/// The residue of `x` in `[0, m)` for `|x| < 2^30`.
///
/// With `recip = 2^40 / m + e`, `0 < e <= 1`, the estimate `x * recip / 2^40`
/// differs from `x / m` by `x * e / 2^40`, which is less than `1 / m` in
/// magnitude. Its floor is therefore the true quotient, except that a
/// negative multiple of `m` comes out one too small and leaves the remainder
/// `m`. The masked subtraction folds that case back to zero.
#[inline(always)]
const fn reduce(x: i32, m: i32, recip: i64) -> i32 {
    debug_assert!(-RANGE < x && x < RANGE);
    let quotient = ((x as i64 * recip) >> SHIFT) as i32;
    let r = x - quotient * m;
    r - (m & ((m - 1 - r) >> 31))
}

/// `x mod Q` in `[0, Q)` for `|x| < 2^30`.
#[inline(always)]
pub(crate) const fn mod_q(x: i32) -> i32 {
    const RECIP: i64 = reciprocal(Q);
    reduce(x, Q, RECIP)
}

/// `x mod Q2` in `[0, Q2)` for `|x| < 2^30`.
#[inline(always)]
pub(crate) const fn mod_q2(x: i32) -> i32 {
    const RECIP: i64 = reciprocal(Q2);
    reduce(x, Q2, RECIP)
}

/// `x - m` if `x >= m`, otherwise `x`, for `0 <= x < 2m`.
#[inline(always)]
pub(crate) const fn reduce_once(x: i32, m: i32) -> i32 {
    let t = x - m;
    t + (m & (t >> 31))
}

/// `round(x * Q2 / Q)` in `[0, Q2]` for `x` in `[0, Q)`.
///
/// This is `floor((2 * x * Q2 + Q) / (2 * Q))`. Q is odd, so there are no
/// ties. The numerator stays below `2^20`, far inside the range where the
/// 32-bit reciprocal gives the exact quotient.
#[inline(always)]
pub(crate) const fn round_q_to_q2(x: i32) -> i32 {
    const RECIP: u64 = (1 << 32) / (2 * Q as u64) + 1;
    debug_assert!(0 <= x && x < Q);
    let numerator = (2 * x * Q2 + Q) as u64;
    ((numerator * RECIP) >> 32) as i32
}

/// Quotient and remainder of `x` by the public divisor `d >= 2`, given
/// `recip = u32::MAX / d`.
///
/// The estimate `x * recip / 2^32` is the quotient or one less, because
/// `recip > 2^32 / d - 1` and `x < 2^32`. One masked step corrects it.
#[inline(always)]
pub(crate) const fn divrem_u32(x: u32, d: u32, recip: u32) -> (u32, u32) {
    let q = ((x as u64 * recip as u64) >> 32) as u32;
    let r = x - q * d;
    let over = (r >= d) as u32;
    (q + over, r - (d & over.wrapping_neg()))
}

/// Quotient and remainder of `x` by the public divisor `d >= 2`, given
/// `recip = u64::MAX / d`. See [`divrem_u32`].
#[inline(always)]
pub(crate) const fn divrem_u64(x: u64, d: u64, recip: u64) -> (u64, u64) {
    let q = ((x as u128 * recip as u128) >> 64) as u64;
    let r = x - q * d;
    let over = (r >= d) as u64;
    (q + over, r - (d & over.wrapping_neg()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Inputs that cover a dense interval around zero, every multiple of the
    /// modulus neighbourhood near the range limits, and a coarse sweep.
    fn inputs(m: i32) -> impl Iterator<Item = i32> {
        let dense = -(1 << 22)..=(1 << 22);
        let edges = (RANGE - 4 * m..RANGE).flat_map(|x| [x, -x]);
        let sweep = (-RANGE + 1..RANGE).step_by(104_729);
        dense.chain(edges).chain(sweep)
    }

    #[test]
    fn signed_reduction_matches_rem_euclid() {
        for x in inputs(Q) {
            assert_eq!(mod_q(x), x.rem_euclid(Q), "{x} mod Q");
        }
        for x in inputs(Q2) {
            assert_eq!(mod_q2(x), x.rem_euclid(Q2), "{x} mod Q2");
        }
    }

    #[test]
    fn rounding_matches_the_specification() {
        // The specification rounds y = 2x + Q * bit from Z_2Q to Z_Q2.
        for x in 0..Q {
            for bit in 0..2 {
                let y = 2 * x + Q * bit;
                let want = ((y * Q2 + Q) / (2 * Q)) % Q2;
                let got = reduce_once(round_q_to_q2(x) + Q2 / 2 * bit, Q2);
                assert_eq!(got, want, "x = {x}, bit = {bit}");
            }
        }
    }

    #[test]
    fn unsigned_division_matches_operators() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for d in [
            2u64,
            3,
            4,
            12,
            256,
            360,
            768,
            769,
            360u64.pow(3),
            769u64.pow(3),
            u32::MAX as u64,
        ] {
            let (d32, r32) = (d as u32, u32::MAX / d as u32);
            let r64 = u64::MAX / d;
            for i in 0..100_000u64 {
                // Multiples of the divisor and their neighbours stress the
                // correction step.
                let x = match i % 4 {
                    0 => next(),
                    1 => (next() / d).wrapping_mul(d),
                    2 => (next() / d).wrapping_mul(d).wrapping_sub(1),
                    _ => u64::MAX - i,
                };
                assert_eq!(divrem_u64(x, d, r64), (x / d, x % d));
                let x = match i % 4 {
                    3 => u32::MAX - i as u32,
                    _ => x as u32,
                };
                assert_eq!(divrem_u32(x, d32, r32), (x / d32, x % d32));
                let x = (x / d32).wrapping_mul(d32);
                assert_eq!(divrem_u32(x, d32, r32), (x / d32, 0));
            }
        }
    }
}
