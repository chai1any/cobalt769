//! Hazardous building blocks for tests, vectors and benchmarks.
//!
//! Nothing here is needed to use the KEM, and each item can break its
//! security when misused. The module exists only with the `hazmat` feature.

use crate::{Ciphertext, MSG_BYTES, N, PublicKey, Q, Q2, SharedSecret, kem, ring};

/// Coefficients of a ring element, constant term first.
pub type Poly = [i32; N];

/// Encapsulates with caller-supplied randomness instead of fresh entropy.
///
/// `m` is the secret 33-byte encapsulation randomness, not a payload. It must
/// be uniform and used once: whoever learns it learns the shared secret, and
/// a repeated value under the same key repeats the ciphertext and the secret.
/// Use [`encaps`](crate::encaps) unless you are reproducing test vectors.
pub fn encaps_deterministic(pk: &PublicKey, m: &[u8; MSG_BYTES]) -> (Ciphertext, SharedSecret) {
    kem::encaps_deterministic(pk, m)
}

/// The exact integer product of `a` and `b` reduced by `x^769 = x + 1`,
/// without reduction of the coefficients.
///
/// The result is returned by value and is not cleared. Do not pass secrets.
///
/// # Panics
///
/// If a coefficient of `a` exceeds `Q - 1 = 768` in magnitude or one of `b`
/// exceeds `Q2 / 2 = 180`. The two-prime reconstruction is exact only up to
/// the products of such operands.
pub fn ring_mul(a: &Poly, b: &Poly) -> Poly {
    let largest = |p: &Poly| p.iter().fold(0, |acc, &v| acc.max(v.unsigned_abs()));
    assert!(
        largest(a) < Q as u32 && largest(b) <= (Q2 / 2) as u32,
        "ring_mul operand out of range"
    );
    *ring::ring_mul(a, b)
}
