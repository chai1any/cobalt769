//! The message code: interleaved blocks of the `[32, 11, 12]` extended
//! BCH code, with constant-time maximum-likelihood decoding.
//!
//! Block `b` occupies the coefficients `b + BLOCKS * j` for `j < 32`. A code bit
//! moves its coefficient by `Q2 / 2`. The decoder scores all 2048 codewords
//! of a block at once with a Walsh-Hadamard transform and keeps the first
//! best one, without a secret-dependent branch or index.
use super::{MSG_BYTES, N, Poly, Q2};
use crate::wipe::Wipe;
use zeroize::Zeroizing;

/// Interleaved code blocks per message.
pub(crate) const BLOCKS: usize = N / LENGTH;
/// Message bits per block.
pub(crate) const MESSAGE_BITS: usize = 11;
/// Code bits per block.
pub(crate) const LENGTH: usize = 32;
/// Codewords per block.
pub(crate) const WORDS: usize = 1 << MESSAGE_BITS;
/// Generator polynomial of the cyclic `[31, 11, 11]` BCH code, of degree 20.
const GENERATOR: u32 = 0x1626d5;

/// The codeword of the 11-bit message `m`: its multiple of [`GENERATOR`],
/// extended by an overall parity bit.
pub(crate) const fn word(m: u32) -> u32 {
    let mut w = 0;
    let mut i = 0;
    while i < MESSAGE_BITS {
        w ^= (GENERATOR << i) & 0u32.wrapping_sub((m >> i) & 1);
        i += 1;
    }
    w | ((w.count_ones() & 1) << 31)
}

/// The code bits of `m` at their coefficients. Trailing coefficients beyond the last block are zero.
pub(crate) fn encode(m: &[u8; MSG_BYTES]) -> Wipe<i32, N> {
    let mut out = Wipe::new([0; N]);
    for b in 0..BLOCKS {
        let mut idx = 0;
        for k in 0..MESSAGE_BITS {
            let p = b * MESSAGE_BITS + k;
            idx |= (((m[p / 8] >> (p % 8)) & 1) as u32) << k;
        }
        let w = word(idx);
        for j in 0..LENGTH {
            out[b + BLOCKS * j] = ((w >> j) & 1) as i32;
        }
    }
    out
}

/// Generator column `j` as an 11-bit label: coordinate `j` of `word(m)` is
/// the parity of `LABEL[j] & m`.
pub(crate) const LABEL: [usize; LENGTH] = {
    let mut a = [0; LENGTH];
    let mut j = 0;
    while j < LENGTH {
        let mut k = 0;
        while k < MESSAGE_BITS {
            a[j] |= (((word(1 << k) >> j) & 1) as usize) << k;
            k += 1;
        }
        j += 1;
    }
    a
};

/// `SIGN[a][x]` is -1 when `a & x` has odd parity and 0 otherwise, so that
/// `(y ^ s) - s` negates `y` exactly for odd parity. The failure certificate
/// shares the rows and columns below eight.
pub(crate) static SIGN: [[i16; 32]; 32] = {
    let mut a = [[0; 32]; 32];
    let mut i = 0;
    while i < 32 {
        let mut x = 0;
        while x < 32 {
            a[i][x] = -(((i & x).count_ones() & 1) as i16);
            x += 1;
        }
        i += 1;
    }
    a
};
// The cost of candidate m is sum_j y_j * bit_j(word(m)) = (sum_j y_j - W[m]) / 2
// where W is the Walsh-Hadamard transform of the histogram placing y_j at the
// public index LABEL[j]. The first minimum cost is the first maximum of W.
const LANES: usize = 32;
type Row = [i16; LANES];
/// Three transform stages on the same lane of eight rows.
#[inline(always)]
fn stages(mut v: [i16; 8]) -> [i16; 8] {
    for (i, j) in [
        (0, 1),
        (2, 3),
        (4, 5),
        (6, 7),
        (0, 2),
        (1, 3),
        (4, 6),
        (5, 7),
        (0, 4),
        (1, 5),
        (2, 6),
        (3, 7),
    ] {
        (v[i], v[j]) = (v[i] + v[j], v[i] - v[j]);
    }
    v
}
/// Rows `first`, `first + step`, ... as a local copy, which lets one loop
/// over the lanes carry all eight through the stages in registers.
#[inline(always)]
fn rows(a: &[i16; WORDS], first: usize, step: usize) -> [Row; 8] {
    let mut r = [[0; LANES]; 8];
    for (t, r) in r.iter_mut().enumerate() {
        r.copy_from_slice(&a[(first + step * t) * LANES..][..LANES]);
    }
    r
}
/// The message whose codewords are nearest to `w`, whose coefficients are
/// in `[0, Q2)`. Ties go to the smallest message of the block.
pub(crate) fn decode(w: &Poly) -> Zeroizing<[u8; MSG_BYTES]> {
    let mut m = Zeroizing::new([0; MSG_BYTES]);
    let mut a = Wipe::new([0i16; WORDS]);
    for b in 0..BLOCKS {
        a.fill(0);
        // The five low index bits are transformed directly per coordinate.
        for j in 0..LENGTH {
            let t = w[b + BLOCKS * j];
            let y = (Q2 / 2 - 2 * t.min(Q2 - t)) as i16;
            let row = &mut a[LABEL[j] & !31..][..LANES];
            for (x, &sign) in row.iter_mut().zip(&SIGN[LABEL[j] & 31]) {
                *x += (y ^ sign) - sign;
            }
        }
        // The three high index bits, on rows eight apart.
        for i in 0..8 {
            let mut r = rows(&a, i, 8);
            for l in 0..LANES {
                let v = stages([
                    r[0][l], r[1][l], r[2][l], r[3][l], r[4][l], r[5][l], r[6][l], r[7][l],
                ]);
                for (r, v) in r.iter_mut().zip(v) {
                    r[l] = v;
                }
            }
            for (t, r) in r.iter().enumerate() {
                a[(i + 8 * t) * LANES..][..LANES].copy_from_slice(r);
            }
        }
        // The three middle bits, on adjacent rows in rising order. Each
        // lane keeps its maximum and the first row that reached it.
        let mut best = [i16::MIN; LANES];
        let mut first = [0i16; LANES];
        for i in 0..8 {
            let r = rows(&a, 8 * i, 1);
            for l in 0..LANES {
                let v = stages([
                    r[0][l], r[1][l], r[2][l], r[3][l], r[4][l], r[5][l], r[6][l], r[7][l],
                ]);
                for (t, v) in v.into_iter().enumerate() {
                    let above = -i16::from(v > best[l]);
                    first[l] ^= (first[l] ^ (8 * i + t) as i16) & above;
                    best[l] = best[l].max(v);
                }
            }
        }
        // Ordering by value and then by complemented index selects the
        // first maximum with a single reduction and no comparison of lanes.
        let mut key = [0u32; LANES];
        for l in 0..LANES {
            let index = first[l] as u16 * LANES as u16 + l as u16;
            key[l] = u32::from(best[l] as u16 ^ 0x8000) << 16 | u32::from(!index);
        }
        for half in [16, 8, 4, 2, 1] {
            let (low, high) = key.split_at_mut(half);
            for (x, &y) in low.iter_mut().zip(high.iter()) {
                *x = (*x).max(y);
            }
        }
        let idx = !(key[0] as u16);
        for k in 0..MESSAGE_BITS {
            let p = MESSAGE_BITS * b + k;
            m[p / 8] |= (((idx >> k) & 1) as u8) << (p % 8);
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_distance_is_twelve() {
        let lightest = (1..WORDS as u32).map(|m| word(m).count_ones()).min();
        assert_eq!(lightest, Some(12));
    }

    #[test]
    fn decoding_inverts_encoding() {
        let m: [u8; MSG_BYTES] = std::array::from_fn(|i| (i * 89 + 7) as u8);
        let mut w = [0; N];
        for (w, &bit) in w.iter_mut().zip(encode(&m).iter()) {
            *w = Q2 / 2 * bit;
        }
        assert_eq!(*decode(&w), m);
        // Five errors per block stay within half the minimum distance.
        for b in 0..BLOCKS {
            for j in 0..5 {
                let i = b + BLOCKS * ((7 * b + 3 * j) % LENGTH);
                w[i] = Q2 / 2 - w[i];
            }
        }
        assert_eq!(*decode(&w), m);
    }
}
