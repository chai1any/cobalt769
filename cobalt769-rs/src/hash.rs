//! Hashing: SHAKE256 under the `COBALT769/` domain prefix, and SHA3-384 for
//! the public-key and ciphertext digests.
//!
//! Both are the FIPS 202 sponge over the Keccak-f\[1600\] permutation of the
//! `keccak` crate. The sponge is written out here for two reasons: its
//! bookkeeping advances by whole lanes and single bytes without dividing a
//! length by the rate, and the state, which absorbs secrets, is cleared on
//! drop. The unit tests compare it with the `sha3` crate.

use crate::HASH_BYTES;
use zeroize::{Zeroize, Zeroizing};

/// Prefix of every SHAKE256 input. Part of the wire format.
const DOMAIN: &[u8] = b"COBALT769/";

/// Sponge parameters of one FIPS 202 function.
#[derive(Clone, Copy)]
struct Function {
    /// Bytes absorbed or squeezed per permutation. A multiple of eight.
    rate: usize,
    /// Domain-separation bits followed by the first padding bit.
    suffix: u8,
}

const SHAKE256: Function = Function {
    rate: 136,
    suffix: 0x1f,
};
const SHA3_384: Function = Function {
    rate: 104,
    suffix: 0x06,
};

/// A Keccak sponge, absorbing or squeezing at byte `pos` of the rate.
struct Sponge {
    state: [u64; 25],
    pos: usize,
    function: Function,
}

impl Sponge {
    fn new(function: Function) -> Self {
        Self {
            state: [0; 25],
            pos: 0,
            function,
        }
    }

    /// Completes a block: permutes once `pos` has reached the rate.
    #[inline(always)]
    fn wrap(&mut self) {
        if self.pos == self.function.rate {
            keccak::f1600(&mut self.state);
            self.pos = 0;
        }
    }

    fn absorb_byte(&mut self, byte: u8) {
        self.state[self.pos / 8] ^= u64::from(byte) << (8 * (self.pos % 8));
        self.pos += 1;
        self.wrap();
    }

    fn absorb(&mut self, mut input: &[u8]) {
        // Single bytes up to a lane boundary, whole lanes, single bytes.
        while !self.pos.is_multiple_of(8) && !input.is_empty() {
            self.absorb_byte(input[0]);
            input = &input[1..];
        }
        let (lanes, tail) = input.as_chunks::<8>();
        for lane in lanes {
            self.state[self.pos / 8] ^= u64::from_le_bytes(*lane);
            self.pos += 8;
            self.wrap();
        }
        for &byte in tail {
            self.absorb_byte(byte);
        }
    }

    /// Pads the input and switches to squeezing.
    fn finish(mut self) -> Reader {
        let last = self.function.rate - 1;
        self.state[self.pos / 8] ^= u64::from(self.function.suffix) << (8 * (self.pos % 8));
        self.state[last / 8] ^= 0x80 << (8 * (last % 8));
        self.pos = self.function.rate;
        Reader(self)
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

/// The output stream of a finished sponge.
pub(crate) struct Reader(Sponge);

impl Reader {
    /// Fills `out` with the next bytes of the stream.
    pub(crate) fn read(&mut self, mut out: &mut [u8]) {
        let sponge = &mut self.0;
        while !sponge.pos.is_multiple_of(8) && !out.is_empty() {
            out[0] = (sponge.state[sponge.pos / 8] >> (8 * (sponge.pos % 8))) as u8;
            sponge.pos += 1;
            out = &mut out[1..];
        }
        let (lanes, tail) = out.as_chunks_mut::<8>();
        for lane in lanes {
            sponge.wrap();
            *lane = sponge.state[sponge.pos / 8].to_le_bytes();
            sponge.pos += 8;
        }
        if !tail.is_empty() {
            sponge.wrap();
            let lane = sponge.state[sponge.pos / 8].to_le_bytes();
            tail.copy_from_slice(&lane[..tail.len()]);
            sponge.pos += tail.len();
        }
    }
}

/// The SHAKE256 output stream of `DOMAIN || label || parts...`.
pub(crate) fn stream(label: &[u8], parts: &[&[u8]]) -> Reader {
    let mut sponge = Sponge::new(SHAKE256);
    sponge.absorb(DOMAIN);
    sponge.absorb(label);
    for part in parts {
        sponge.absorb(part);
    }
    sponge.finish()
}

/// The first `L` bytes of [`stream`], cleared on drop.
pub(crate) fn shake<const L: usize>(label: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; L]> {
    let mut out = Zeroizing::new([0; L]);
    stream(label, parts).read(&mut out[..]);
    out
}

/// SHA3-384 of a public byte string.
pub(crate) fn hash(x: &[u8]) -> [u8; HASH_BYTES] {
    let mut sponge = Sponge::new(SHA3_384);
    sponge.absorb(x);
    let mut out = [0; HASH_BYTES];
    sponge.finish().read(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{
        Digest, Sha3_384, Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    };

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn empty_input_vectors() {
        // FIPS 202 values for the empty message.
        assert_eq!(
            hex(&hash(b"")),
            "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a\
             c3713831264adb47fb6bd1e058d5f004"
        );
        let mut out = [0; 32];
        Sponge::new(SHAKE256).finish().read(&mut out);
        assert_eq!(
            hex(&out),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }

    #[test]
    fn sha3_384_matches_the_sha3_crate() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 131 + 7) as u8).collect();
        for len in (0..=330).chain([817, 922, 1000]) {
            let want: [u8; HASH_BYTES] = Sha3_384::digest(&data[..len]).into();
            assert_eq!(hash(&data[..len]), want, "length {len}");
        }
    }

    #[test]
    fn shake256_matches_the_sha3_crate() {
        let data: Vec<u8> = (0..700u32).map(|i| (i * 89 + 3) as u8).collect();
        for len in (0..=300).chain([408, 543, 544, 545, 700]) {
            for cut in [0, 1, 7, 8, 9, 135, 136, 137] {
                // Absorb in two parts and squeeze in pieces of every
                // alignment, across several blocks.
                let cut = cut.min(len);
                let mut reader = stream(b"label", &[&data[..cut], &data[cut..len]]);
                let mut reference = Shake256::default();
                reference.update(DOMAIN);
                reference.update(b"label");
                reference.update(&data[..len]);
                let mut reference = reference.finalize_xof();
                for piece in [1, 2, 5, 8, 16, 3, 136, 137, 386, 1, 64] {
                    let (mut got, mut want) = (vec![0; piece], vec![0; piece]);
                    reader.read(&mut got);
                    reference.read(&mut want);
                    assert_eq!(got, want, "length {len}, cut {cut}, piece {piece}");
                }
            }
        }
    }
}
