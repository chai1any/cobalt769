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
/// strictly within `2Q`: each difference is bounded by `Q + 8Q²/65536 + 2 < 2Q`
/// for both field moduli. Each loose representative of zero is therefore 0 or ±Q. The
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
    for bit in (0..(Q - 2).ilog2() + 1).rev() {
        scale = mod_q(scale * scale);
        if ((Q - 2) >> bit) & 1 != 0 {
            scale = mod_q(scale * f0);
        }
    }
    Wipe::new(std::array::from_fn(|i| {
        mod_q(scale * i32::from(v[N - 1 - i]))
    }))
}

/// Executable specification of the recurrence on the two smallest inputs,
/// for each ring that includes this file. Inputs and outputs are canonical
/// coefficient vectors, independent of the internal Montgomery scaling.
#[cfg(test)]
mod inverse_spec {
    use super::*;

    #[test]
    fn inverse_of_one_is_one() {
        let mut one = [0i32; N];
        one[0] = 1;
        let inv = inverse(&one);
        assert_eq!(inv[0], 1);
        assert!(inv[1..].iter().all(|&v| v == 0));
    }

    #[test]
    fn inverse_of_x_is_x_to_the_n_minus_1_minus_1() {
        // x (x^(N-1) - 1) = x^N - x = 1 in F_Q[x] / (x^N - x - 1).
        let mut x = [0i32; N];
        x[1] = 1;
        let inv = inverse(&x);
        assert_eq!(inv[0], Q - 1);
        assert_eq!(inv[N - 1], 1);
        assert!(inv[1..N - 1].iter().all(|&v| v == 0));
    }
}
