//! Key generation, encapsulation and decapsulation.
//!
//! The KEM is a Fujisaki-Okamoto transform with implicit rejection around a
//! deterministic encryption: `c = round_{Q -> Q2}(h * r) + (Q2 / 2) * code(m)`
//! for the public key `h = g / f`, a ternary `r` derived from `m`, and a
//! `[32, 11, 12]` block code. The holder of `f` recovers `m` from `c * f`.

use super::{
    CT_BYTES, Ciphertext, DITHER_BYTES, DOMAIN, Error, HASH_BYTES, MSG_BYTES, N, PK_BYTES,
    PublicKey, Q, Q2, Seed, SharedSecret, arith, bch, certificate, radix,
    ring::{self, Hat, mul_hat, ring_mul, transform},
    round,
};
use crate::{
    hash::{hash, shake, stream},
    wipe::Wipe,
};
use std::fmt;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Bytes of the pre-key that the final key derivation consumes, and of the
/// rejection secret that replaces it for an invalid ciphertext.
const PREKEY_BYTES: usize = 48;
/// Bytes that hold the two bits of each of the N ternary coefficients.
const CBD_BYTES: usize = (2 * N).div_ceil(8);

/// An expanded secret key, ready for repeated decapsulation.
///
/// It is derived from a [`Seed`] by [`keygen_from_seed`] and has no encoding
/// of its own: store the seed. All secret fields are cleared on drop and the
/// `Debug` output is redacted.
pub struct SecretKey {
    /// Spectrum of the secret polynomial `f`.
    f: Hat,
    /// Spectrum of the public polynomial `h`, for re-encryption.
    h: Hat,
    /// The implicit-rejection secret.
    z: Zeroizing<[u8; PREKEY_BYTES]>,
    /// SHA3-384 of the encoded public key.
    hpk: [u8; HASH_BYTES],
    /// The failure-probability bound that admitted this key.
    #[cfg(feature = "hazmat")]
    certificate: certificate::Certificate,
}

// Every field that depends on the seed clears itself on drop.
impl ZeroizeOnDrop for SecretKey {}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl SecretKey {
    /// The little-endian integer `C` of this key's failure certificate:
    /// under the noise model of the specification, decapsulation of an
    /// honest ciphertext fails with probability at most `C / 2^448`.
    ///
    /// The value is derived from the secret polynomials. Treat it as secret.
    #[cfg(feature = "hazmat")]
    pub fn certificate_numerator(&self) -> [u8; 64] {
        self.certificate.to_le_bytes()
    }
}

/// `N` coefficients in `{-1, 0, 1}`, each the difference of two input bits.
fn cbd(bytes: &[u8]) -> Wipe<i32, N> {
    Wipe::new(std::array::from_fn(|i| {
        let pair = bytes[i / 4] >> (2 * (i % 4));
        i32::from(pair & 1) - i32::from((pair >> 1) & 1)
    }))
}

/// Derives a key pair from a seed.
///
/// Candidates `(f, g)` are drawn from the seed's output stream until one has
/// an acceptable failure certificate. The work per candidate follows a fixed
/// schedule, but the number of candidates depends on the seed, so the running
/// time reveals that count. Expand a seed once and keep the [`SecretKey`]
/// instead of re-deriving it per operation.
pub fn keygen_from_seed(seed: &Seed) -> (PublicKey, SecretKey) {
    let seed = seed.as_bytes();
    let mut reader = stream(DOMAIN, b"kg", &[seed]);
    loop {
        let mut coins = Wipe::new([0; 2 * CBD_BYTES]);
        reader.read(&mut coins[..]);
        // f = 2 f' + 1 is a unit of the field for every ternary f'.
        let mut f = cbd(&coins[..CBD_BYTES]);
        let g = cbd(&coins[CBD_BYTES..]);
        for x in f.iter_mut() {
            *x *= 2;
        }
        f[0] += 1;
        let certificate = certificate::certificate(&f, &g);
        let g_nonzero = g.iter().fold(0, |acc, v| acc | v) != 0;
        if !(certificate.acceptable() & g_nonzero) {
            continue;
        }
        let mut h = ring_mul(&ring::inverse(&f), &g);
        for x in h.iter_mut() {
            *x = arith::mod_q(*x);
        }
        let pk = radix::pack::<{ Q as u32 }, PK_BYTES>(&h);
        let sk = SecretKey {
            f: transform(&f),
            h: transform(&h),
            z: shake(DOMAIN, b"z", &[seed]),
            hpk: hash(&pk),
            #[cfg(feature = "hazmat")]
            certificate,
        };
        return (PublicKey::from_keygen(pk), sk);
    }
}

/// Generates a key pair from fresh operating-system entropy.
///
/// The seed is discarded, so the secret key cannot be stored. To keep a key,
/// call [`Seed::generate`] and [`keygen_from_seed`] instead.
///
/// # Errors
///
/// [`Error::Entropy`] if the entropy source fails.
pub fn keygen() -> Result<(PublicKey, SecretKey), Error> {
    Ok(keygen_from_seed(&Seed::generate()?))
}

/// The pre-key followed by the encryption coins for message `m`.
fn derive(
    hpk: &[u8; HASH_BYTES],
    m: &[u8; MSG_BYTES],
) -> Zeroizing<[u8; PREKEY_BYTES + CBD_BYTES + DITHER_BYTES]> {
    shake(DOMAIN, b"G", &[hpk, m])
}

/// The shared secret for a pre-key and the ciphertext it travelled in.
fn kdf(pre: &[u8], ct: &[u8; CT_BYTES]) -> SharedSecret {
    SharedSecret::new(*shake(DOMAIN, b"K", &[pre, &hash(ct)]))
}

/// Deterministic encryption of `m` under the spectrum of `h`.
fn encrypt(h: &Hat, m: &[u8; MSG_BYTES], coins: &[u8]) -> [u8; CT_BYTES] {
    let mut u = mul_hat(h, &cbd(&coins[..CBD_BYTES]));
    let bits = bch::encode(m);
    // Rounds 2 (h r mod Q) + Q bit from Z_2Q to Z_Q2. The bit contributes
    // exactly Q2 / 2, so only h r needs the rounding.
    for (i, (x, &bit)) in u.iter_mut().zip(bits.iter()).enumerate() {
        let rounded = round(arith::mod_q(*x), &coins[CBD_BYTES..], i);
        *x = arith::reduce_once(rounded + Q2 / 2 * bit, Q2);
    }
    radix::pack::<{ Q2 as u32 }, CT_BYTES>(&u)
}

/// Encapsulation with caller-supplied randomness `m`.
pub(crate) fn encaps_deterministic(
    pk: &PublicKey,
    m: &[u8; MSG_BYTES],
) -> (Ciphertext, SharedSecret) {
    let pk = pk.as_bytes();
    let (h, canonical) = radix::unpack::<{ Q as u32 }, PK_BYTES>(pk);
    debug_assert!(canonical, "PublicKey holds a canonical encoding");
    let output = derive(&hash(pk), m);
    let ct = encrypt(&transform(&h), m, &output[PREKEY_BYTES..]);
    let shared = kdf(&output[..PREKEY_BYTES], &ct);
    (Ciphertext::from_bytes(ct), shared)
}

/// Encapsulates a fresh shared secret to `pk`.
///
/// # Errors
///
/// [`Error::Entropy`] if the entropy source fails.
pub fn encaps(pk: &PublicKey) -> Result<(Ciphertext, SharedSecret), Error> {
    let mut m = Zeroizing::new([0; MSG_BYTES]);
    getrandom::getrandom(&mut m[..])?;
    Ok(encaps_deterministic(pk, &m))
}

/// Recovers the shared secret of `ct`.
///
/// This never fails. A ciphertext that was not produced for this key yields a
/// pseudorandom secret that is fixed by the key and the ciphertext, through
/// the same sequence of operations as a valid one.
pub fn decaps(sk: &SecretKey, ct: &Ciphertext) -> SharedSecret {
    let ct = ct.as_bytes();
    let (mut c, canonical) = radix::unpack::<{ Q2 as u32 }, CT_BYTES>(ct);
    // Centred lift to [-Q2 / 2, Q2 / 2].
    for x in c.iter_mut() {
        *x -= Q2 & -((*x > Q2 / 2) as i32);
    }
    let mut w = mul_hat(&sk.f, &c);
    for x in w.iter_mut() {
        *x = arith::mod_q2(*x);
    }
    let m = bch::decode(&w);
    let mut output = derive(&sk.hpk, &m);
    let expected = Wipe::new(encrypt(&sk.h, &m, &output[PREKEY_BYTES..]));
    // One accumulated difference feeds a single constant-time test.
    let difference = expected.iter().zip(ct).fold(0, |d, (x, y)| d | (x ^ y));
    let good = difference.ct_eq(&0u8) & Choice::from(canonical as u8);
    for (x, &z) in output[..PREKEY_BYTES].iter_mut().zip(sk.z.iter()) {
        *x = u8::conditional_select(&z, x, good);
    }
    kdf(&output[..PREKEY_BYTES], ct)
}
