//! Cobalt-769D with dithered rounding and a refined Hoeffding certificate.
pub use crate::{Error, HASH_BYTES, SEED_BYTES, SS_BYTES, Seed, SharedSecret};
pub use kem::{SecretKey, decaps, encaps, keygen, keygen_from_seed};
pub use types::{Ciphertext, PublicKey};

/// Degree of the Artin–Schreier field.
pub const N: usize = 769;
/// Field characteristic.
pub const Q: i32 = 769;
/// Ciphertext coefficient modulus.
pub const Q2: i32 = 600;
/// Encapsulation randomness in bytes.
pub const MSG_BYTES: usize = 33;
/// Packed public key size in bytes.
pub const PK_BYTES: usize = radix::bytes(Q as u32);
/// Packed ciphertext size in bytes.
pub const CT_BYTES: usize = radix::bytes(Q2 as u32);

const DOMAIN: &[u8] = b"COBALT769D/";
const DITHER_BYTES: usize = 4 * N;
#[cfg(feature = "hazmat")]
const MUL_BOUND: u32 = 180;
type Poly = [i32; N];

const _: () =
    assert!(PK_BYTES == 922 && CT_BYTES == 888 && MSG_BYTES * 8 == bch::BLOCKS * bch::MESSAGE_BITS);

#[path = "../bch.rs"]
mod bch;
#[cfg(feature = "hazmat")]
#[path = "../hazmat.rs"]
pub mod hazmat;
#[path = "../kem.rs"]
mod kem;
#[path = "../types.rs"]
mod types;
use crate::{radix, ring};
mod certificate;
mod rounding;
use rounding::round;

mod arith {
    pub(super) use crate::arith::{mod_q, reduce_once};
    #[inline(always)]
    pub(super) fn mod_q2(x: i32) -> i32 {
        crate::arith::mod_const::<{ super::Q2 }>(x)
    }
}
