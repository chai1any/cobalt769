//! Reciprocal division by a public constant.
/// Quotient and remainder of `x` by the public divisor `d >= 2`, given
/// `recip = u32::MAX / d`.
///
/// The estimate `x * recip / 2^32` is the quotient or one less, because
/// `recip >= 2^32 / d - 1` (with equality for `d = 2`) and `x < 2^32`, so
/// the unrounded estimate falls short of `x / d` by strictly less than one.
/// One masked step corrects it.
#[inline(always)]
pub(crate) const fn divrem_u32(x: u32, d: u32, recip: u32) -> (u32, u32) {
    let q = ((x as u64 * recip as u64) >> 32) as u32;
    let r = x - q * d;
    let over = (r >= d) as u32;
    (q + over, r - (d & over.wrapping_neg()))
}

/// Quotient and remainder of `x` by the public divisor `d >= 2`, given
/// `recip = u64::MAX / d`. See [`divrem_u32`].
#[inline(always)]
pub(crate) const fn divrem_u64(x: u64, d: u64, recip: u64) -> (u64, u64) {
    let q = ((x as u128 * recip as u128) >> 64) as u64;
    let r = x - q * d;
    let over = (r >= d) as u64;
    (q + over, r - (d & over.wrapping_neg()))
}
