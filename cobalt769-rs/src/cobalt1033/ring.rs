//! Exact multiplication modulo `x^1033 - x - 1`.
//!
//! Zero padding to 4096 entries holds the 2065-term ordinary convolution.
//! Each unfolded coefficient is bounded by `1033 * 1032 * 224 = 238796544`
//! in magnitude. The centered residue modulo 998244353 is therefore its unique
//! integer lift. At most three centered coefficients enter the trinomial fold.
//! The compile-time checks cover the transform length and both integer ranges.

use super::{N, Poly, Q, Q2, arith::mod_q};
use crate::{
    ring::{inv_mod_2_16, mont},
    wipe::Wipe,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

const SIZE: usize = 4096;
const P: u32 = 998_244_353;
const BOUND: i64 = N as i64 * (Q - 1) as i64 * (Q2 / 2) as i64;
const _: () = assert!(SIZE >= 2 * N - 1 && 2 * BOUND < P as i64 && 3 * BOUND <= i32::MAX as i64);

pub(crate) type Hat = Wipe<u32, SIZE>;

/// Compile-time modular exponentiation for twiddles and normalization.
const fn pow(mut base: u64, mut exponent: u32) -> u32 {
    let mut out = 1;
    while exponent != 0 {
        if exponent & 1 != 0 {
            out = out * base % P as u64;
        }
        base = base * base % P as u64;
        exponent >>= 1;
    }
    out as u32
}

// pi * P = -1 mod 2^32. Starting from 1, Newton iteration doubles
// the number of correct low bits each time.
const PI: u32 = {
    let mut inv = 1u32;
    let mut n = 0;
    while n < 5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(P.wrapping_mul(inv)));
        n += 1;
    }
    inv.wrapping_neg()
};
const R: u64 = (1u64 << 32) % P as u64;
const R2: u32 = (R * R % P as u64) as u32;
const NINV: u32 = pow(SIZE as u64, P - 2);
const ROOT: u32 = pow(3, (P - 1) / SIZE as u32);
const _: () = assert!(P.wrapping_mul(PI) == u32::MAX && pow(ROOT as u64, SIZE as u32 / 2) == P - 1);

/// Stage of half-width h uses table offsets h through 2h-1.
const fn twiddles(inverse: bool) -> [u32; SIZE] {
    let mut table = [0; SIZE];
    let mut half = 1;
    while half < SIZE {
        let e = (SIZE / (2 * half)) as u32;
        let step = pow(ROOT as u64, if inverse { SIZE as u32 - e } else { e }) as u64;
        let mut w = R;
        let mut j = 0;
        while j < half {
            table[half + j] = w as u32;
            w = w * step % P as u64;
            j += 1;
        }
        half *= 2;
    }
    table
}
static FORWARD: [u32; SIZE] = twiddles(false);
static INVERSE: [u32; SIZE] = twiddles(true);

/// Subtract P if x >= P, for x < 2P < 2^31.
#[inline(always)]
fn reduce(x: u32) -> u32 {
    let rem = x.wrapping_sub(P);
    rem.wrapping_add(P & (rem >> 31).wrapping_neg())
}

/// a b / 2^32 modulo P. Both inputs are reduced, hence the sum fits u64.
#[inline(always)]
fn product(a: u32, b: u32) -> u32 {
    let t = u64::from(a) * u64::from(b);
    let m = (t as u32).wrapping_mul(PI);
    reduce(((t + u64::from(m) * u64::from(P)) >> 32) as u32)
}

/// Forward decimation in frequency, in bit-reversed output order.
pub(crate) fn transform(a: &Poly) -> Hat {
    let mut x = Wipe::new([0; SIZE]);
    for (to, &v) in x.iter_mut().zip(a) {
        // All KEM operands have magnitude at most Q-1.
        *to = product((v + (P as i32 & (v >> 31))) as u32, R2);
    }
    let mut half = SIZE / 2;
    while half != 0 {
        for chunk in x.chunks_mut(2 * half) {
            let (lo, hi) = chunk.split_at_mut(half);
            for ((a, b), &w) in lo.iter_mut().zip(hi).zip(&FORWARD[half..2 * half]) {
                let (u, v) = (*a, *b);
                *a = reduce(u + v);
                *b = product(reduce(u + P - v), w);
            }
        }
        half >>= 1;
    }
    x
}

/// Pointwise product followed by inverse decimation in time and a trinomial fold.
pub(crate) fn mul_hat(a: &Hat, b: &Poly) -> Wipe<i32, N> {
    let mut x = transform(b);
    for (v, &u) in x.iter_mut().zip(a.iter()) {
        *v = product(*v, u);
    }
    let mut half = 1;
    while half < SIZE {
        for chunk in x.chunks_mut(2 * half) {
            let (lo, hi) = chunk.split_at_mut(half);
            for ((a, b), &w) in lo.iter_mut().zip(hi).zip(&INVERSE[half..2 * half]) {
                let (u, v) = (*a, product(*b, w));
                *a = reduce(u + v);
                *b = reduce(u + P - v);
            }
        }
        half *= 2;
    }
    let center = |v| {
        let y = product(v, NINV) as i32;
        y - (P as i32 & -i32::from(y > (P / 2) as i32))
    };
    let mut coeffs = Wipe::new(std::array::from_fn(|i| center(x[i])));
    for (i, &v) in x[N..2 * N - 1].iter().enumerate() {
        let t = center(v);
        coeffs[i] += t;
        coeffs[i + 1] += t;
    }
    coeffs
}

pub(crate) fn ring_mul(a: &Poly, b: &Poly) -> Wipe<i32, N> {
    mul_hat(&transform(a), b)
}

include!("../inverse.rs");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn centered_lift_at_domain_endpoints() {
        let a = [Q - 1; N];
        for b in [Q2 / 2, -Q2 / 2] {
            let mut expected = [0; N];
            for j in 0..2 * N - 1 {
                let terms = N - j.abs_diff(N - 1);
                let c = terms as i32 * (Q - 1) * b;
                if j < N {
                    expected[j] += c;
                } else {
                    expected[j - N] += c;
                    expected[j - N + 1] += c;
                }
            }
            assert_eq!(&*ring_mul(&a, &[b; N]), &expected);
        }
    }

    #[test]
    fn inverse_times_input_is_one() {
        let f: Poly = std::array::from_fn(|i| ((i * 13 + 7) % 23) as i32 - 11);
        let z = ring_mul(&inverse(&f), &f);
        assert_eq!(mod_q(z[0]), 1);
        assert!(z[1..].iter().all(|&v| mod_q(v) == 0));
    }
}
