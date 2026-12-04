//! Hazardous building blocks for tests, vectors and benchmarks.
//!
//! Nothing here is needed to use the KEM, and each item can break its
//! security when misused. The module exists only with the `hazmat` feature.

use super::{Ciphertext, MSG_BYTES, N, PublicKey, Q, SharedSecret, kem, ring};

/// Coefficients of a ring element, constant term first.
pub type Poly = [i32; N];

/// Encapsulates with caller-supplied randomness instead of fresh entropy.
///
/// `m` is the secret encapsulation randomness, not a payload. It must
/// be uniform and used once: whoever learns it learns the shared secret, and
/// a repeated value under the same key repeats the ciphertext and the secret.
/// Use [`encaps`](super::encaps) unless you are reproducing test vectors.
pub fn encaps_deterministic(pk: &PublicKey, m: &[u8; MSG_BYTES]) -> (Ciphertext, SharedSecret) {
    kem::encaps_deterministic(pk, m)
}

/// The exact integer product of `a` and `b` reduced by `x^N = x + 1`,
/// without reduction of the coefficients.
///
/// The result is returned by value and is not cleared. Do not pass secrets.
///
/// # Panics
///
/// If a coefficient of `a` exceeds `Q - 1` in magnitude or one of `b`
/// exceeds this suite’s exact reconstruction bound.
pub fn ring_mul(a: &Poly, b: &Poly) -> Poly {
    let largest = |p: &Poly| p.iter().fold(0, |acc, &v| acc.max(v.unsigned_abs()));
    assert!(
        largest(a) < Q as u32 && largest(b) <= super::MUL_BOUND,
        "ring_mul operand out of range"
    );
    *ring::ring_mul(a, b)
}
