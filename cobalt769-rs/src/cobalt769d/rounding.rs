//! Randomized rounding with a fixed four bytes of dither per coefficient.

use super::{Q, Q2};
use crate::divrem::divrem_u32;

/// Returns floor((Q2 * x + d) / Q), where d is a little-endian word modulo Q.
#[inline(always)]
pub(super) fn round(x: i32, coins: &[u8], i: usize) -> i32 {
    const RECIP: u32 = u32::MAX / Q as u32;
    let word = u32::from_le_bytes(coins[4 * i..][..4].try_into().unwrap());
    let d = divrem_u32(word, Q as u32, RECIP).1;
    divrem_u32((x * Q2) as u32 + d, Q as u32, RECIP).0 as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_dither_and_residue() {
        for x in 0..Q {
            for d in 0..Q {
                let word = (u32::MAX / Q as u32 - 1) * Q as u32 + d as u32;
                assert_eq!(round(x, &word.to_le_bytes(), 0), (x * Q2 + d) / Q);
            }
        }
    }
}
