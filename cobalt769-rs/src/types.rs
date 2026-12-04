//! Opaque byte-string types of the public interface.

use crate::{CT_BYTES, Error, PK_BYTES, Q, SEED_BYTES, SS_BYTES, radix};
use std::fmt;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// `Q^N` as a little-endian integer: the first value that is not the
/// canonical encoding of a public key.
const PK_BOUND: [u8; PK_BYTES] = radix::power(Q as u32);

/// Writes `Name(0123abcd…)` from the leading bytes of a public value.
fn abbreviated(f: &mut fmt::Formatter<'_>, name: &str, bytes: &[u8]) -> fmt::Result {
    write!(f, "{name}(")?;
    for byte in &bytes[..8] {
        write!(f, "{byte:02x}")?;
    }
    f.write_str("…)")
}

/// A validated Cobalt-769 public key.
///
/// Every value of this type is the canonical encoding of a nonzero element of
/// the ring, so [`encaps`](crate::encaps) cannot fail on it. Validation says
/// nothing about who owns the key. Obtain public keys over an authenticated
/// channel.
#[derive(Clone, PartialEq, Eq)]
#[repr(transparent)]
pub struct PublicKey([u8; PK_BYTES]);

impl PublicKey {
    /// Validates an encoded public key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPublicKeyEncoding`] if the bytes, read as a
    /// little-endian integer, are zero or at least `769^769`. Zero encodes
    /// the polynomial `h = 0`, which key generation never produces and under
    /// which a ciphertext would carry its message in the clear.
    pub fn from_bytes(bytes: [u8; PK_BYTES]) -> Result<Self, Error> {
        // Public data, so the comparisons may stop early.
        let zero = bytes.iter().all(|&b| b == 0);
        let below_bound = bytes.iter().rev().lt(PK_BOUND.iter().rev());
        if zero || !below_bound {
            return Err(Error::InvalidPublicKeyEncoding);
        }
        Ok(Self(bytes))
    }

    /// Wraps the packed quotient of key generation, which is canonical and
    /// nonzero by construction.
    pub(crate) fn from_keygen(bytes: [u8; PK_BYTES]) -> Self {
        debug_assert!(Self::from_bytes(bytes).is_ok());
        Self(bytes)
    }

    /// The encoded public key.
    pub const fn as_bytes(&self) -> &[u8; PK_BYTES] {
        &self.0
    }
}

impl TryFrom<&[u8]> for PublicKey {
    type Error = Error;

    /// Checks the length, then validates as [`PublicKey::from_bytes`] does.
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = bytes
            .try_into()
            .map_err(|_| Error::InvalidPublicKeyLength)?;
        Self::from_bytes(bytes)
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        abbreviated(f, "PublicKey", &self.0)
    }
}

/// A Cobalt-769 ciphertext.
///
/// Any byte string of the right length is accepted. Decapsulation maps the
/// ones that do not verify to a pseudorandom shared secret.
#[derive(Clone, PartialEq, Eq)]
#[repr(transparent)]
pub struct Ciphertext([u8; CT_BYTES]);

impl Ciphertext {
    /// Wraps an encoded ciphertext.
    pub const fn from_bytes(bytes: [u8; CT_BYTES]) -> Self {
        Self(bytes)
    }

    /// The encoded ciphertext.
    pub const fn as_bytes(&self) -> &[u8; CT_BYTES] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Ciphertext {
    type Error = Error;

    /// Fails with [`Error::InvalidCiphertextLength`] on any other length
    /// than [`CT_BYTES`].
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = bytes
            .try_into()
            .map_err(|_| Error::InvalidCiphertextLength)?;
        Ok(Self(bytes))
    }
}

impl AsRef<[u8]> for Ciphertext {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        abbreviated(f, "Ciphertext", &self.0)
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    /// `PK_BOUND - 1`, the largest canonical encoding.
    fn largest() -> [u8; PK_BYTES] {
        let mut bytes = PK_BOUND;
        // Q^N is odd, so the decrement does not borrow.
        bytes[0] -= 1;
        bytes
    }

    #[test]
    fn all_zero_public_key_is_rejected() {
        let zero = [0u8; PK_BYTES];
        assert_eq!(
            PublicKey::from_bytes(zero),
            Err(Error::InvalidPublicKeyEncoding)
        );
        assert_eq!(
            PublicKey::try_from(&zero[..]),
            Err(Error::InvalidPublicKeyEncoding)
        );
        // The smallest nonzero value is a valid encoding.
        let mut one = zero;
        one[0] = 1;
        assert!(PublicKey::from_bytes(one).is_ok());
    }

    #[test]
    fn public_key_bound_is_exact() {
        assert_eq!(
            PublicKey::from_bytes(PK_BOUND),
            Err(Error::InvalidPublicKeyEncoding)
        );
        assert_eq!(
            PublicKey::from_bytes([0xff; PK_BYTES]),
            Err(Error::InvalidPublicKeyEncoding)
        );
        assert!(PublicKey::from_bytes(largest()).is_ok());
        // The byte comparison agrees with the digit expansion.
        for (bytes, canonical) in [(PK_BOUND, false), (largest(), true)] {
            let (digits, flag) = radix::unpack::<{ Q as u32 }, PK_BYTES>(&bytes);
            assert_eq!(flag, canonical);
            let all = if canonical { Q - 1 } else { 0 };
            assert!(digits.iter().all(|&d| d == all));
        }
    }

    #[test]
    fn lengths_are_checked() {
        let long = [1u8; PK_BYTES + 1];
        for n in [0, PK_BYTES - 1, PK_BYTES + 1] {
            assert_eq!(
                PublicKey::try_from(&long[..n]),
                Err(Error::InvalidPublicKeyLength)
            );
        }
        for n in [0, CT_BYTES - 1, CT_BYTES + 1] {
            assert_eq!(
                Ciphertext::try_from(&long[..n]),
                Err(Error::InvalidCiphertextLength)
            );
        }
        for n in [0, SEED_BYTES - 1, SEED_BYTES + 1] {
            assert_eq!(
                Seed::try_from(&long[..n]).err(),
                Some(Error::InvalidSeedLength)
            );
        }
        assert!(Ciphertext::try_from(&long[..CT_BYTES]).is_ok());
        assert!(Seed::try_from(&long[..SEED_BYTES]).is_ok());
    }

    #[test]
    fn secrets_are_redacted() {
        let seed = Seed::from_bytes([0xa5; SEED_BYTES]);
        let shared = SharedSecret::new([0xa5; SS_BYTES]);
        assert_eq!(format!("{seed:?}"), "Seed([REDACTED])");
        assert_eq!(format!("{shared:?}"), "SharedSecret([REDACTED])");
        assert_eq!(
            format!("{:?}", Ciphertext::from_bytes([0xa5; CT_BYTES])),
            "Ciphertext(a5a5a5a5a5a5a5a5…)"
        );
    }

    #[test]
    fn shared_secrets_compare() {
        let a = SharedSecret::new([1; SS_BYTES]);
        let mut other = [1; SS_BYTES];
        assert_eq!(a, SharedSecret::new(other));
        other[SS_BYTES - 1] ^= 0x80;
        assert_ne!(a, SharedSecret::new(other));
    }
}
