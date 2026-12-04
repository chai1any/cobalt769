//! The crate's error type.

use std::fmt;

/// Reasons a Cobalt-769 operation can fail.
///
/// Decapsulation never fails: a ciphertext of the right length that does not
/// verify yields a pseudorandom shared secret instead (implicit rejection).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A public key was not exactly [`PK_BYTES`](crate::PK_BYTES) long.
    InvalidPublicKeyLength,
    /// A public key of the right length was all zero or was not the
    /// canonical radix-769 encoding of a ring element.
    InvalidPublicKeyEncoding,
    /// A ciphertext was not exactly [`CT_BYTES`](crate::CT_BYTES) long.
    InvalidCiphertextLength,
    /// A seed was not exactly [`SEED_BYTES`](crate::SEED_BYTES) long.
    InvalidSeedLength,
    /// The operating system's entropy source failed.
    Entropy(getrandom::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPublicKeyLength => "invalid public key length",
            Self::InvalidPublicKeyEncoding => "invalid public key encoding",
            Self::InvalidCiphertextLength => "invalid ciphertext length",
            Self::InvalidSeedLength => "invalid seed length",
            Self::Entropy(_) => "the operating system's entropy source failed",
        })
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Entropy(e) => Some(e),
            _ => None,
        }
    }
}

impl From<getrandom::Error> for Error {
    fn from(e: getrandom::Error) -> Self {
        Self::Entropy(e)
    }
}
