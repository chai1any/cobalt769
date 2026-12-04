//! Cobalt-1033 with a 4096-point auxiliary-prime NTT and a correlated WHT certificate.
pub use crate::{Error, HASH_BYTES, SEED_BYTES, SS_BYTES, Seed, SharedSecret};
pub use kem::{SecretKey, decaps, encaps, keygen, keygen_from_seed};
pub use types::{Ciphertext, PublicKey};

/// Degree of the Artin–Schreier field.
pub const N: usize = 1033;
/// Field characteristic.
pub const Q: i32 = 1033;
/// Ciphertext coefficient modulus.
pub const Q2: i32 = 448;
/// Encapsulation randomness in bytes.
pub const MSG_BYTES: usize = 44;
/// Packed public key size in bytes.
pub const PK_BYTES: usize = radix::bytes(Q as u32);
/// Packed ciphertext size in bytes.
pub const CT_BYTES: usize = radix::bytes(Q2 as u32);

const DOMAIN: &[u8] = b"COBALT1033/";
const DITHER_BYTES: usize = 0;
#[cfg(feature = "hazmat")]
const MUL_BOUND: u32 = (Q2 / 2) as u32;
type Poly = [i32; N];

const _: () = assert!(
    PK_BYTES == 1293 && CT_BYTES == 1138 && MSG_BYTES * 8 == bch::BLOCKS * bch::MESSAGE_BITS
);

#[path = "../arith.rs"]
mod arith;
#[path = "../bch.rs"]
mod bch;
#[path = "../certificate.rs"]
mod certificate;
#[cfg(feature = "hazmat")]
#[path = "../hazmat.rs"]
pub mod hazmat;
#[path = "../kem.rs"]
mod kem;
#[path = "../radix.rs"]
mod radix;
mod ring;
#[path = "../types.rs"]
mod types;
const CERT_BITS: u32 = 180;
const _: () =
    assert!(6 * 32 * 32 * (Q as u128 * Q2 as u128 / 4).pow(2) * (1 << 16) < (1u128 << 63));

#[inline(always)]
fn round(x: i32, _: &[u8], _: usize) -> i32 {
    arith::round_q_to_q2(x)
}
