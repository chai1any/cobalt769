//! Exact multiplication in `Z[x] / (x^N - x - 1)` and inversion modulo Q.
//!
//! A product is an integer convolution followed by one trinomial fold. The
//! convolution runs as two length-2048 number-theoretic transforms modulo the
//! auxiliary primes 12289 and 18433, whose residues are recombined by the
//! Chinese remainder theorem. This is exact as long as every *unfolded*
//! coefficient lies within the centred interval of 12289 * 18433, which the
//! operand bound [`COEFF_MAX`] on one side and `Q2 / 2` on the other ensures
//! (see the `largest_coefficients` test).
//!
//! All lanes are 16-bit with Montgomery and Barrett-style reductions built
//! from multiplications and shifts. The interval-arithmetic test
//! `stage_bounds` proves that no lane overflows.
use crate::{N, Poly, Q, arith::mod_q, wipe::Wipe};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// Largest coefficient magnitude of a multiplication operand.
pub(crate) const COEFF_MAX: i32 = Q - 1;
const SIZE: usize = 2048;
const HALF: usize = SIZE / 2;
const STAGES: usize = 11;
/// Both residue spectra of a polynomial, one after the other.
pub(crate) type Hat = Wipe<i16, { 2 * SIZE }>;
const P0: i16 = 12289;
const P1: i16 = 18433;

/// `p^-1 mod 2^16` for odd `p`, by Newton iteration.
const fn inv_mod_2_16(p: i16) -> i16 {
    let mut x = 1u16;
    let mut i = 0;
    while i < 5 {
        x = x.wrapping_mul(2u16.wrapping_sub((p as u16).wrapping_mul(x)));
        i += 1;
    }
    x as i16
}
/// `a^n mod p`. Compile-time only.
const fn pow(mut a: u64, mut n: u64, p: u64) -> u64 {
    let mut r = 1;
    while n > 0 {
        if n & 1 != 0 {
            r = r * a % p;
        }
        a = a * a % p;
        n >>= 1;
    }
    r
}
/// The representative of `v mod p` in `[-p/2, p/2]`. Compile-time only.
const fn centered(v: u64, p: i16) -> i16 {
    let v = (v % p as u64) as i32;
    (if v > p as i32 / 2 { v - p as i32 } else { v }) as i16
}
/// A constant `c` as the pair `(c 2^16 mod p, that times p^-1 mod 2^16)`.
/// Compile-time only.
const fn montgomery(c: u64, p: i16) -> [i16; 2] {
    let m = centered((c % p as u64) << 16, p);
    [m, m.wrapping_mul(inv_mod_2_16(p))]
}
/// `x * c / 2^16 mod p` for the pair `c`, valid for `|x * c[0]| < 2^15 p`.
/// The result is within `p / 2 + |x * c[0]| / 2^16` of zero.
#[inline(always)]
fn mont<const P: i16>(x: i16, c: [i16; 2]) -> i16 {
    let hi = ((i32::from(x) * i32::from(c[0])) >> 16) as i16;
    let low = x.wrapping_mul(c[1]);
    hi.wrapping_sub(((i32::from(low) * i32::from(P)) >> 16) as i16)
}
/// `x` minus `t * p`, where `t` is `x * k / 2^15` rounded and `k = 2^15 / p`
/// rounded is two or three. For `|x| <= 3p/2` the result is within
/// `2p/3 + 2` of zero.
#[inline(always)]
fn near<const P: i16>(x: i16) -> i16 {
    let odd = const {
        let k = ((1 << 15) + P as i32 / 2) / P as i32;
        assert!(k == 2 || k == 3);
        k == 3
    };
    let y = if odd { x + (x >> 1) } else { x };
    let t = ((y >> 13) + 1) >> 1;
    x.wrapping_sub(t.wrapping_mul(P))
}
// Every stage pairs x[i] with x[i + HALF] and writes the results side by
// side, or the reverse. After s forward stages the array interleaves 2^s
// cyclic transforms, so the twiddle of pair i is the root to the power i
// with its s low bits cleared. Forward values stay within 0.7p of zero and
// backward values within 1.25p, so no sum or difference leaves 16 bits.
/// Montgomery multipliers and their products with `p^-1 mod 2^16`.
type Twiddles = [[i16; HALF]; 2];
/// The transform constants of one auxiliary prime.
struct Roots {
    forward: [Twiddles; STAGES],
    inverse: [Twiddles; STAGES],
    // 2^16 / SIZE, which removes the stage doublings and the factor 2^-16
    // of the pointwise product, and that times the inverse of the other
    // prime for the reconstruction.
    scale: [i16; 2],
    lift: [i16; 2],
}
/// Tables for the prime `p` with the given generator of its unit group.
const fn roots(p: i16, generator: u64, other: i16) -> Roots {
    let q = p as u64;
    let w = pow(generator, (q - 1) / SIZE as u64, q);
    assert!(pow(w, HALF as u64, q) == q - 1);
    let mut forward = [[[0; HALF]; 2]; STAGES];
    let mut inverse = [[[0; HALF]; 2]; STAGES];
    let mut s = 0;
    while s < STAGES {
        let mut i = 0;
        while i < HALF {
            let e = ((i >> s) << s) as u64;
            let (f, b) = (
                montgomery(pow(w, e, q), p),
                montgomery(pow(w, SIZE as u64 - e, q), p),
            );
            (forward[s][0][i], forward[s][1][i]) = (f[0], f[1]);
            (inverse[s][0][i], inverse[s][1][i]) = (b[0], b[1]);
            i += 1;
        }
        s += 1;
    }
    let scale = (1u64 << 16) % q * pow(SIZE as u64 % q, q - 2, q) % q;
    Roots {
        forward,
        inverse,
        scale: montgomery(scale, p),
        lift: montgomery(scale * pow(other as u64 % q, q - 2, q) % q, p),
    }
}
static R0: Roots = roots(P0, 11, P1);
static R1: Roots = roots(P1, 5, P0);

/// One forward stage from `x` into `y`.
#[inline(always)]
fn forward<const P: i16>(x: &[i16; SIZE], y: &mut [i16; SIZE], w: &Twiddles) {
    let (lo, hi) = x.split_at(HALF);
    let (pairs, _) = y.as_chunks_mut::<2>();
    for ((((out, &a), &b), &w), &wp) in pairs.iter_mut().zip(lo).zip(hi).zip(&w[0]).zip(&w[1]) {
        out[0] = near::<P>(a + b);
        out[1] = mont::<P>(a - b, [w, wp]);
    }
}
/// One inverse stage from `y` into `x`.
#[inline(always)]
fn backward<const P: i16>(y: &[i16; SIZE], x: &mut [i16; SIZE], w: &Twiddles) {
    let (lo, hi) = x.split_at_mut(HALF);
    let (pairs, _) = y.as_chunks::<2>();
    for ((((pair, lo), hi), &w), &wp) in pairs.iter().zip(lo).zip(hi).zip(&w[0]).zip(&w[1]) {
        let a = near::<P>(pair[0]);
        let b = mont::<P>(pair[1], [w, wp]);
        *lo = a + b;
        *hi = a - b;
    }
}
/// Leaves the spectrum of `a` in `y`. The stages alternate between the
/// buffers. Coefficients within [`COEFF_MAX`] of zero are already centred
/// residues of either prime, so they enter the first stage unreduced.
fn spectrum<const P: i16>(a: &Poly, roots: &Roots, x: &mut [i16; SIZE], y: &mut [i16; SIZE]) {
    const { assert!(COEFF_MAX <= P as i32 / 2) };
    x[N..].fill(0);
    for (out, &v) in x.iter_mut().zip(a) {
        debug_assert!(v.abs() <= COEFF_MAX);
        *out = v as i16;
    }
    for pair in roots.forward[..STAGES - 1].chunks_exact(2) {
        forward::<P>(x, y, &pair[0]);
        forward::<P>(y, x, &pair[1]);
    }
    forward::<P>(x, y, &roots.forward[STAGES - 1]);
}
/// Both spectra of `a`, whose coefficients are within [`COEFF_MAX`] of zero.
pub(crate) fn transform(a: &Poly) -> Hat {
    let mut out = Wipe::new([0; 2 * SIZE]);
    let mut x = Wipe::new([0; SIZE]);
    let mut y = Wipe::new([0; SIZE]);
    let (lo, hi) = out.split_at_mut(SIZE);
    spectrum::<P0>(a, &R0, &mut x, &mut y);
    lo.copy_from_slice(&y[..]);
    spectrum::<P1>(a, &R1, &mut x, &mut y);
    hi.copy_from_slice(&y[..]);
    out
}
/// The pointwise product with the cached spectrum, back through the stages
/// into `x`. The result is not scaled.
fn product<const P: i16>(
    a: &[i16],
    b: &Poly,
    roots: &Roots,
    x: &mut [i16; SIZE],
    y: &mut [i16; SIZE],
) {
    spectrum::<P>(b, roots, x, y);
    for (v, &u) in y.iter_mut().zip(a) {
        *v = mont::<P>(u, [*v, v.wrapping_mul(const { inv_mod_2_16(P) })]);
    }
    for pair in roots.inverse[1..].chunks_exact(2).rev() {
        backward::<P>(y, x, &pair[1]);
        backward::<P>(x, y, &pair[0]);
    }
    backward::<P>(y, x, &roots.inverse[0]);
}
/// The exact product of the polynomial behind `a` with `b`, folded once by
/// `x^N = x + 1`. Coefficients of `b` are within [`COEFF_MAX`] of zero.
pub(crate) fn mul_hat(a: &Hat, b: &Poly) -> Wipe<i32, N> {
    let mut x0 = Wipe::new([0; SIZE]);
    let mut x1 = Wipe::new([0; SIZE]);
    let mut y = Wipe::new([0; SIZE]);
    let (a0, a1) = a.split_at(SIZE);
    product::<P0>(a0, b, &R0, &mut x0, &mut y);
    product::<P1>(a1, b, &R1, &mut x1, &mut y);
    // v = r0 + P0 * ((r1 - r0) / P0 mod P1) with both residues centered,
    // for the 2N - 1 coefficients of the product.
    let mut wide = Wipe::new([0i32; 2 * N - 1]);
    for ((out, &u), &v) in wide.iter_mut().zip(x0.iter()).zip(x1.iter()) {
        let r0 = center::<P0>(mont::<P0>(u, R0.scale));
        let t = center::<P1>(mont::<P1>(v, R1.lift).wrapping_sub(mont::<P1>(r0, LIFT0)));
        *out = i32::from(r0) + i32::from(P0) * i32::from(t);
    }
    let mut out = Wipe::new([0; N]);
    out.copy_from_slice(&wide[..N]);
    for (i, &v) in wide[N..].iter().enumerate() {
        out[i] += v;
        out[i + 1] += v;
    }
    out
}
/// `1 / P0 mod P1` as a multiplier for values that are not in Montgomery form.
const LIFT0: [i16; 2] = montgomery(pow(P0 as u64, P1 as u64 - 2, P1 as u64), P1);
/// The representative of `x` in `[-p/2, p/2]` for `|x| < 2p`.
#[inline(always)]
fn center<const P: i16>(x: i16) -> i16 {
    let x = near::<P>(x);
    let x = x + (P & (x >> 15));
    x - (P & -i16::from(x > const { P / 2 }))
}
/// The exact folded product of `a` and `b`. See [`mul_hat`].
pub(crate) fn ring_mul(a: &Poly, b: &Poly) -> Wipe<i32, N> {
    mul_hat(&transform(a), b)
}

/// Q as a lane modulus.
const QL: i16 = Q as i16;
/// Divsteps that reduce any `g` of degree below N against the modulus.
const DIVSTEPS: usize = 2 * N - 1;

/// `g0 * f - f0 * g` up to the unit `2^-16`, one lane of a divstep.
#[inline(always)]
fn eliminate(f: i16, g: i16, f0: [i16; 2], g0: [i16; 2]) -> i16 {
    mont::<QL>(g, f0) - mont::<QL>(f, g0)
}

/// The inverse of the unit `a` in `F_Q[x] / (x^N - x - 1)`, coefficients in
/// `[0, Q)`, by constant-time polynomial divsteps (Bernstein and Yang).
///
/// Each divstep scales `g` and `r` by the same unit `2^-16`, which leaves the
/// swap decisions and the final quotient `v / f[0]` unchanged. Entries stay
/// within `2 * (Q/2 + 37)` of zero, so every product is below `2^15 Q`. The
/// swap is a masked exchange driven by a [`Choice`].
pub(crate) fn inverse(a: &Poly) -> Wipe<i32, N> {
    let mut f = Wipe::new([0i16; N + 1]);
    let mut g = Wipe::new([0i16; N + 1]);
    let mut v = Wipe::new([0i16; N + 1]);
    let mut r = Wipe::new([0i16; N + 1]);
    // f is the reversed modulus x^N - x - 1 and g the reversed input.
    f[0] = 1;
    f[N - 1] = -1;
    f[N] = -1;
    r[0] = 1;
    for (out, &coefficient) in g.iter_mut().zip(a.iter().rev()) {
        *out = mod_q(coefficient) as i16;
    }
    let mut delta = 1i32;
    for _ in 0..DIVSTEPS {
        v.copy_within(..N, 1);
        v[0] = 0;
        // Swap when delta > 0 and g(0) is nonzero modulo Q. The loose
        // representative of g(0) is zero exactly when it is 0, Q or -Q.
        let g0 = g[0];
        let g0_zero = g0.ct_eq(&0) | g0.ct_eq(&QL) | g0.ct_eq(&-QL);
        let delta_positive = Choice::from((delta.wrapping_neg() >> 31) as u8 & 1);
        let swap = delta_positive & !g0_zero;
        delta = 1 + i32::conditional_select(&delta, &-delta, swap);
        for (f, g) in f.iter_mut().zip(g.iter_mut()) {
            i16::conditional_swap(f, g, swap);
        }
        for (v, r) in v.iter_mut().zip(r.iter_mut()) {
            i16::conditional_swap(v, r, swap);
        }
        let f0 = [f[0], f[0].wrapping_mul(const { inv_mod_2_16(QL) })];
        let g0 = [g[0], g[0].wrapping_mul(const { inv_mod_2_16(QL) })];
        for (g, &f) in g.iter_mut().zip(f.iter()) {
            *g = eliminate(f, *g, f0, g0);
        }
        for (r, &v) in r.iter_mut().zip(v.iter()) {
            *r = eliminate(v, *r, f0, g0);
        }
        g.copy_within(1.., 0);
        g[N] = 0;
    }
    // 1 / f(0) = f(0)^(Q - 2) by a square-and-multiply over the public
    // exponent.
    let f0 = mod_q(i32::from(f[0]));
    let mut scale = 1;
    for bit in (0..10).rev() {
        scale = mod_q(scale * scale);
        if ((Q - 2) >> bit) & 1 != 0 {
            scale = mod_q(scale * f0);
        }
    }
    Wipe::new(std::array::from_fn(|i| {
        mod_q(scale * i32::from(v[N - 1 - i]))
    }))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inverse_times_input_is_one() {
        // f = 2 f' + 1 with a ternary f', as in key generation.
        let f: Poly =
            std::array::from_fn(|i| 2 * ((i * i + 3 * i) % 3) as i32 - 2 + i32::from(i == 0));
        let product = ring_mul(&inverse(&f), &f);
        assert_eq!(mod_q(product[0]), 1);
        assert!(product[1..].iter().all(|&v| mod_q(v) == 0));
    }

    // Worst cases over a whole interval: `near` by enumeration and `mont`
    // by its stated bound with multipliers up to c.
    fn near_bound<const P: i16>(limit: i32) -> i32 {
        // The first prime forms 3x/2 on the way.
        let widest = if P == P0 { limit + limit / 2 } else { limit };
        assert!(widest <= i32::from(i16::MAX));
        (-limit..=limit)
            .map(|x| i32::from(near::<P>(x as i16)).abs())
            .max()
            .unwrap()
    }
    fn mont_bound<const P: i16>(limit: i32, c: i32) -> i32 {
        i32::from(P) / 2 + limit * c / 65536 + 2
    }
    fn lanes_stay_in_range<const P: i16>() {
        let half = i32::from(P) / 2;
        let mut forward = half;
        for _ in 0..STAGES {
            forward = near_bound::<P>(2 * forward).max(mont_bound::<P>(2 * forward, half));
        }
        assert!(10 * forward <= 7 * i32::from(P));
        let mut backward = mont_bound::<P>(forward, forward);
        for _ in 0..STAGES {
            backward = near_bound::<P>(backward) + mont_bound::<P>(backward, half);
        }
        assert!(4 * backward <= 5 * i32::from(P));
        // The reconstruction centers a scaled value and, for the second
        // prime, the difference of two products.
        let scaled = mont_bound::<P>(backward, half);
        assert!(near_bound::<P>(scaled + mont_bound::<P>(i32::from(P0) / 2, half)) < i32::from(P));
    }
    #[test]
    fn stage_bounds() {
        lanes_stay_in_range::<P0>();
        lanes_stay_in_range::<P1>();
    }
    #[test]
    fn largest_coefficients() {
        // Unfolded coefficients reach 769 * 768 * 180, close to the limit.
        const { assert!(769 * 768 * 180 < P0 as i64 * P1 as i64 / 2 - P0 as i64) };
        for sign in [1, -1] {
            let a = [768; N];
            let b = [180 * sign; N];
            let product = ring_mul(&a, &b);
            // Coefficient j of the unfolded product has this many terms.
            let terms = |j: usize| N as i32 - (j as i32 - (N as i32 - 1)).abs();
            for (i, &v) in product.iter().enumerate() {
                let mut want = terms(i);
                if i < N - 1 {
                    want += terms(N + i);
                }
                if i > 0 {
                    want += terms(N + i - 1);
                }
                assert_eq!(v, want * 768 * 180 * sign);
            }
        }
    }
}
