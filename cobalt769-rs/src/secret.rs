//! Secret byte strings shared by every suite.
use crate::{Error, SEED_BYTES, SS_BYTES};
use std::fmt;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The 48-byte secret from which a key pair is derived.
///
/// This is the storage form of the secret key. It is cleared on drop and its
/// `Debug` output is redacted.
#[derive(Zeroize, ZeroizeOnDrop)]
#[repr(transparent)]
pub struct Seed([u8; SEED_BYTES]);

impl Seed {
    /// Draws a fresh seed from the operating system.
    ///
    /// # Errors
    ///
    /// [`Error::Entropy`] if the entropy source fails.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Self([0; SEED_BYTES]);
        getrandom::getrandom(&mut seed.0)?;
        Ok(seed)
    }

    /// Wraps existing seed bytes. The caller remains responsible for
    /// clearing its own copy.
    pub const fn from_bytes(bytes: [u8; SEED_BYTES]) -> Self {
        Self(bytes)
    }

    /// The secret seed bytes.
    pub const fn as_bytes(&self) -> &[u8; SEED_BYTES] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Seed {
    type Error = Error;

    /// Fails with [`Error::InvalidSeedLength`] on any other length than
    /// [`SEED_BYTES`].
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = bytes.try_into().map_err(|_| Error::InvalidSeedLength)?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed([REDACTED])")
    }
}

/// The 32-byte secret shared by encapsulation and decapsulation.
///
/// It is cleared on drop, its `Debug` output is redacted, and every
/// comparison, including `==`, runs in constant time.
#[derive(Zeroize, ZeroizeOnDrop)]
#[repr(transparent)]
pub struct SharedSecret([u8; SS_BYTES]);

impl SharedSecret {
    /// Wraps the output of the final key derivation.
    pub(crate) const fn new(bytes: [u8; SS_BYTES]) -> Self {
        Self(bytes)
    }

    /// The secret bytes.
    pub const fn as_bytes(&self) -> &[u8; SS_BYTES] {
        &self.0
    }
}

impl ConstantTimeEq for SharedSecret {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SharedSecret {}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret([REDACTED])")
    }
}
