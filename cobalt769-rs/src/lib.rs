//! Cobalt-769, a compact research key encapsulation mechanism.
//!
//! **This is an unaudited implementation of a novel scheme. Do not use it to
//! protect real data.**
//!
//! Cobalt-769 works in the field `F_769[x] / (x^769 - x - 1)` with ciphertexts
//! rounded to the modulus 360. A public key is 922 bytes, a ciphertext 817
//! bytes and a shared secret 32 bytes. A 48-byte [`Seed`] is the storage form
//! of the secret key.
//!
//! # Example
//!
//! ```
//! use cobalt769::{Seed, decaps, encaps, keygen_from_seed};
//!
//! # fn main() -> Result<(), cobalt769::Error> {
//! // Recipient: keep the seed, publish the public key.
//! let seed = Seed::generate()?;
//! let (public_key, secret_key) = keygen_from_seed(&seed);
//!
//! // Sender: derive a shared secret and a ciphertext that transports it.
//! let (ciphertext, sent) = encaps(&public_key)?;
//!
//! // Recipient: recover the same secret.
//! let received = decaps(&secret_key, &ciphertext);
//! assert_eq!(sent, received);
//! # Ok(())
//! # }
//! ```
//!
//! Byte strings from outside enter through [`PublicKey::try_from`] and
//! [`Ciphertext::try_from`]. A public key is validated once, there, and
//! [`encaps`] is then infallible apart from the entropy source. [`decaps`]
//! never fails: an invalid ciphertext yields a pseudorandom secret.
//!
//! # Side channels
//!
//! [`encaps`] and [`decaps`] use no secret-dependent branch, memory index or
//! division. Quotients and remainders of secret values use explicit
//! multiply-and-shift reductions and selections use the `subtle` crate, so
//! this holds at every optimisation level rather than by courtesy of the
//! optimiser. [`keygen_from_seed`] handles each candidate key the same way
//! but reveals how many candidates the seed needed. Secret intermediates are
//! cleared when dropped. The crate contains no `unsafe` code.
//!
//! # Features
//!
//! - `cli` (default): the `cobalt769` file-encryption tool and its AEAD
//!   dependencies. Library users can disable default features.
//! - `hazmat`: deterministic encapsulation, raw ring multiplication and the
//!   failure certificate, in the `hazmat` module, for tests and benchmarks.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod arith;
mod bch;
mod certificate;
mod error;
mod hash;
#[cfg(feature = "hazmat")]
pub mod hazmat;
mod kem;
mod radix;
mod ring;
mod types;
mod wipe;

pub use error::Error;
pub use kem::{SecretKey, decaps, encaps, keygen, keygen_from_seed};
pub use types::{Ciphertext, PublicKey, Seed, SharedSecret};

/// Degree of the ring `Z_Q[x] / (x^N - x - 1)`.
pub const N: usize = 769;
/// Modulus of public-key coefficients. `Q = N` makes the ring a field.
pub const Q: i32 = 769;
/// Modulus of ciphertext coefficients.
pub const Q2: i32 = 360;

// A message bit moves a coefficient by Q2 / 2, the decoder halves that again,
// and the failure certificate needs its largest quotient numerator,
// 6 * 32^2 * (Q * Q2 / 4)^2 * 2^16, to fit a signed 64-bit word.
const _: () = assert!(
    Q2 % 4 == 0
        && Q2 >= 4
        && Q2 <= 768
        && 6 * 32 * 32 * (Q as u128 * Q2 as u128 / 4).pow(2) * (1 << 16) < (1u128 << 63)
);

/// Length in bytes of a [`Seed`].
pub const SEED_BYTES: usize = 48;
/// Length in bytes of the SHA3-384 digests of public keys and ciphertexts.
pub const HASH_BYTES: usize = 48;
/// Length in bytes of the random message that encapsulation transports.
pub const MSG_BYTES: usize = 33;
/// Length in bytes of a [`SharedSecret`].
pub const SS_BYTES: usize = 32;
/// Length in bytes of an encoded [`PublicKey`].
pub const PK_BYTES: usize = radix::bytes(Q as u32);
/// Length in bytes of an encoded [`Ciphertext`].
pub const CT_BYTES: usize = radix::bytes(Q2 as u32);

const _: () =
    assert!(PK_BYTES == 922 && CT_BYTES == 817 && MSG_BYTES * 8 == bch::BLOCKS * bch::MESSAGE_BITS);

/// Coefficients of a ring element, constant term first.
pub(crate) type Poly = [i32; N];
