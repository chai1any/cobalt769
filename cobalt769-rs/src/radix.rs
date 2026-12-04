//! Radix packing: N digits of a base B as the little-endian integer
//! `sum d_i B^i`, the densest byte encoding of a polynomial.
//!
//! Packing is a Horner evaluation over 64-bit limbs. Unpacking splits the
//! integer with a remainder tree of precomputed reciprocals and finishes with
//! short divisions by reciprocal multiplication. Every loop bound and every
//! divisor is a public function of B, and no step branches on the data or
//! uses a hardware division.
use super::{N, Poly};
use crate::{
    divrem::{divrem_u32, divrem_u64},
    wipe::Wipe,
};

/// Bytes that hold the largest valid integer, `base^N - 1`.
pub(crate) const fn bytes(base: u32) -> usize {
    let mut a = [0u32; N];
    let mut used = 1;
    let mut j = 0;
    while j < N {
        let mut carry = (base - 1) as u64;
        let mut i = 0;
        while i < used {
            let v = a[i] as u64 * base as u64 + carry;
            a[i] = v as u32;
            carry = v >> 32;
            i += 1;
        }
        if carry != 0 {
            a[used] = carry as u32;
            used += 1;
        }
        j += 1;
    }
    (used - 1) * 4 + ((32 - a[used - 1].leading_zeros()) as usize).div_ceil(8)
}
/// `base^N` in `L` little-endian bytes: the least integer that is not a
/// canonical encoding.
pub(crate) const fn power<const L: usize>(base: u32) -> [u8; L] {
    let mut limbs = [0u32; N];
    limbs[0] = 1;
    let mut j = 0;
    while j < N {
        let mut carry = 0u64;
        let mut i = 0;
        while i < N {
            let v = limbs[i] as u64 * base as u64 + carry;
            limbs[i] = v as u32;
            carry = v >> 32;
            i += 1;
        }
        assert!(carry == 0);
        j += 1;
    }
    let mut out = [0u8; L];
    let mut i = 0;
    while i < 4 * N {
        let byte = (limbs[i / 4] >> (8 * (i % 4))) as u8;
        if i < L {
            out[i] = byte;
        } else {
            assert!(byte == 0);
        }
        i += 1;
    }
    out
}

/// Digits are handled in groups of K where `G = B^K < 2^63`, so one group
/// fits a 64-bit limb and the normalising shift below is at least one.
/// Returns `(K, G)`. Compile-time only.
const fn group(base: u32) -> (usize, u64) {
    let (mut k, mut g) = (0, 1u64);
    while g <= (u64::MAX >> 1) / base as u64 {
        g *= base as u64;
        k += 1;
    }
    (k, g)
}
/// Every suite radix is at most Q. The largest packed value fits this many limbs.
const CAP: usize = bytes(super::Q as u32).div_ceil(8);
// Packing passes per sweep. Each pass has its own carry chain, so several
// run concurrently in the out-of-order core. The group count is padded to a
// multiple of WAVE with zero groups above digit N.
const WAVE: usize = 4;
const PAD: usize = N.div_ceil(group(super::Q as u32).0).next_multiple_of(WAVE);
// Unpacking cuts each group into at most three pieces below 2^32.
const PIECES: usize = 3 * LEAVES * LEAF;
// Digits of all leaves when every piece is padded to h digits.
const SPREAD: usize = 2 * (N - 1);
/// The most digits h with `cut = B^h` below `2^32`, as `(h, cut)`.
/// Compile-time only.
const fn piece(base: u32) -> (usize, u32) {
    let (mut h, mut cut) = (0, 1u32);
    while cut <= u32::MAX / base {
        cut *= base;
        h += 1;
    }
    (h, cut)
}

/// Packs digits in `[0, B)` into `L = bytes(B)` bytes.
pub(crate) fn pack<const B: u32, const L: usize>(p: &Poly) -> [u8; L] {
    let (k, g) = const { group(B) };
    let bits = const { group_bits(B) };
    const { assert!(B >= 2 && B <= super::Q as u32 && L.div_ceil(8) <= CAP) };
    let n = L.div_ceil(8);
    let count = const { N.div_ceil(group(B).0) };
    let mut limbs = Wipe::new([0u64; CAP]);
    let mut groups = Wipe::new([0u64; PAD]);
    for (i, v) in groups[..count].iter_mut().enumerate() {
        let digits = &p[i * k..N.min((i + 1) * k)];
        *v = digits
            .iter()
            .rev()
            .fold(0, |v, &d| v * u64::from(B) + d as u64);
    }
    // Horner from the top group. After j nonzero groups the value is below
    // G^j < 2^(bits*j), which gives a public bound on the limbs in use.
    let mut left = count.next_multiple_of(WAVE);
    while left > 0 {
        let mut carry = [0u64; WAVE];
        for (c, &v) in carry.iter_mut().zip(groups[left - WAVE..left].iter().rev()) {
            *c = v;
        }
        left -= WAVE;
        let used = (bits * (count - left)).div_ceil(64).min(n);
        for v in limbs[..used].iter_mut() {
            let mut x = *v;
            for c in carry.iter_mut() {
                let t = u128::from(x) * u128::from(g) + u128::from(*c);
                x = t as u64;
                *c = (t >> 64) as u64;
            }
            *v = x;
        }
    }
    std::array::from_fn(|i| (limbs[i / 8] >> (8 * (i % 8))) as u8)
}
/// Division of `(u1, u0)` by a normalised `d` with `u1 < d`, using the
/// reciprocal `floor((2^128 - 1) / d) - 2^64` (Moeller and Granlund,
/// Algorithm 4). Both corrections are masked.
#[inline(always)]
fn div_limb(u1: u64, u0: u64, d: u64, inv: u64) -> (u64, u64) {
    let q = u128::from(inv) * u128::from(u1) + ((u128::from(u1) << 64) | u128::from(u0));
    let (mut q1, q0) = (((q >> 64) as u64).wrapping_add(1), q as u64);
    let mut r = u0.wrapping_sub(q1.wrapping_mul(d));
    let m = 0u64.wrapping_sub((r > q0) as u64);
    q1 = q1.wrapping_add(m);
    r = r.wrapping_add(d & m);
    let m = 0u64.wrapping_sub((r >= d) as u64);
    (q1.wrapping_sub(m), r.wrapping_sub(d & m))
}

// Unpacking splits the integer in a binary tree. A node holding c groups,
// M < c <= 2M for a power of two M, is divided by G^M with a precomputed
// reciprocal. The quotient and remainder are independent, so the divisions
// of one tree level and the long divisions of all leaves overlap in the
// out-of-order core. Every length below is a public function of B.
const LEAF: usize = 8;
const LEVELS: usize = 5;
const LEAVES: usize = (N + 1).div_ceil(6 * LEAF);
// Limbs in the largest divisor or reciprocal.
const WIDE: usize = if N == 769 { 120 } else { 128 };
// Limbs in one tree level.
const ROW: usize = 2 * WIDE;
// Both constants sit FRONT limbs into their arrays, with zero limbs on each
// side for the four-limb windows of `rows`.
const FRONT: usize = 4;
/// Divisor and reciprocal of one tree level.
struct Level {
    // G^M in nd limbs.
    d: [u64; WIDE + 8],
    nd: usize,
    // floor(2^(64 * (kx + 1)) / G^M), or one less, in kx - nd + 2 limbs,
    // where every dividend of the level is below 2^(64 * kx).
    mu: [u64; WIDE + 8],
    kx: usize,
}
/// The shape of the remainder tree for one base and length.
struct Plan {
    // Groups, including the one that receives digits at and above N.
    count: usize,
    levels: usize,
    level: [Level; LEVELS],
}
/// Bits that hold any value below G. Compile-time only.
const fn group_bits(base: u32) -> usize {
    64 - group(base).1.leading_zeros() as usize
}
/// Limbs that hold any value below `G^c`, for G of `bits` bits.
const fn limbs(bits: usize, c: usize) -> usize {
    (c * bits).div_ceil(64)
}
/// Limbs that hold any value below `G^c`. Compile-time only.
const fn bound(base: u32, c: usize) -> usize {
    limbs(group_bits(base), c)
}
/// The tree for `len`-byte encodings in the given base. Compile-time only.
const fn plan(base: u32, len: usize) -> Plan {
    let (k, g) = group(base);
    // An L-byte input is below 256 B^N. Choose the group count so that
    // G^count is not smaller.
    let mut extra = 0;
    let mut reach = 1u32;
    while reach < 256 {
        reach *= base;
        extra += 1;
    }
    let count = (N + extra).div_ceil(k);
    assert!(count.div_ceil(LEAF) <= LEAVES && len.div_ceil(8) <= bound(base, count));
    assert!(bound(base, LEAF) <= LEAF);
    let h = piece(base).0;
    assert!(k.div_ceil(h) <= 3 && count.div_ceil(LEAF) * LEAF * k.div_ceil(h) * h <= SPREAD);
    const EMPTY: Level = Level {
        d: [0; WIDE + 8],
        nd: 0,
        mu: [0; WIDE + 8],
        kx: 0,
    };
    let mut level = [EMPTY; LEVELS];
    let mut levels = 0;
    while (LEAF << levels) < count {
        assert!(levels < LEVELS);
        let m = LEAF << levels;
        let top = if 2 * m < count { 2 * m } else { count };
        let kx = bound(base, top);
        assert!(kx + 2 <= ROW);
        // num = 2^(64 * (kx + 1)) and den = 1, then den *= G and num /= G.
        let mut num = [0u64; ROW];
        let mut den = [0u64; WIDE];
        num[kx + 1] = 1;
        den[0] = 1;
        let mut j = 0;
        while j < m {
            let mut carry = 0u64;
            let mut i = 0;
            while i < WIDE {
                let t = den[i] as u128 * g as u128 + carry as u128;
                den[i] = t as u64;
                carry = (t >> 64) as u64;
                i += 1;
            }
            assert!(carry == 0);
            let mut rem = 0u64;
            let mut i = ROW;
            while i > 0 {
                i -= 1;
                let t = ((rem as u128) << 64) | num[i] as u128;
                num[i] = (t / g as u128) as u64;
                rem = (t % g as u128) as u64;
            }
            j += 1;
        }
        let mut nd = WIDE;
        while den[nd - 1] == 0 {
            nd -= 1;
        }
        assert!(nd >= 2 && kx >= nd && kx - nd + 2 <= WIDE);
        // The reciprocal has one limb more only when G^M is a power of
        // 2^64. One less than it then fits and serves equally.
        let exact = num[kx - nd + 2] != 0;
        let mut mu = [0u64; WIDE + 8];
        let mut d = [0u64; WIDE + 8];
        let mut i = 0;
        while i < ROW {
            if i < kx - nd + 2 {
                mu[FRONT + i] = if exact { u64::MAX } else { num[i] };
                assert!(!exact || num[i] == 0);
            } else {
                assert!(num[i] == (exact && i == kx - nd + 2) as u64);
            }
            if i < WIDE {
                d[FRONT + i] = den[i];
            }
            i += 1;
        }
        level[levels] = Level { d, nd, mu, kx };
        levels += 1;
    }
    Plan {
        count,
        levels,
        level,
    }
}
/// `acc[p] += sum over w of m[w] * v[p + 3 - w]`, for every p, as one carry
/// chain. Returns the two carry limbs. Four multiplier limbs per sweep keep
/// four independent products in flight.
#[inline(always)]
fn rows(m: [u64; 4], v: &[u64], acc: &mut [u64]) -> u128 {
    let mut carry = 0u128;
    for (out, v) in acc.iter_mut().zip(v.windows(4)) {
        // The four products are summed first, so the chain through `carry`
        // is one addition per limb.
        let p: [u128; 4] = std::array::from_fn(|w| u128::from(m[w]) * u128::from(v[3 - w]));
        let (a, c0) = p[0].overflowing_add(p[1]);
        let (b, c1) = p[2].overflowing_add(p[3]);
        let (a, c2) = a.overflowing_add(b);
        let (a, c3) = a.overflowing_add(carry + u128::from(*out));
        *out = a as u64;
        let top = u64::from(c0) + u64::from(c1) + u64::from(c2) + u64::from(c3);
        carry = (a >> 64) | (u128::from(top) << 64);
    }
    carry
}
/// `acc += m * v` as one carry chain, for a quotient shorter than one sweep.
#[inline(always)]
fn row(m: u64, v: &[u64], acc: &mut [u64]) {
    let mut carry = 0;
    for (out, &v) in acc.iter_mut().zip(v) {
        let t = u128::from(m) * u128::from(v) + u128::from(*out) + u128::from(carry);
        *out = t as u64;
        carry = (t >> 64) as u64;
    }
}
/// `x = q * G^M + r` for x below `G^c`. The estimate
/// `floor(floor(x / 2^(64 * (nd - 2))) * mu / 2^(64 * (kx - nd + 3)))`
/// drops the product columns more than two limbs below the cut. It never
/// exceeds the quotient and falls short of it by at most one: truncating x,
/// mu and the product loses less than `2^-64`, `2^-63` and `(kx + 1) 2^-64`.
#[inline(always)]
fn split(
    x: &[u64],
    lv: &Level,
    nq: usize,
    rem: &mut [u64],
    quo: &mut [u64],
    tmp: &mut [u64; WIDE + 8],
) {
    let nd = lv.nd;
    let smu = lv.kx - nd + 2;
    let limb = |i: usize| if i < x.len() { x[i] } else { 0 };
    // Row i of the high limbs meets the top i + 1 limbs of mu, so column p
    // of tmp has weight 2^(64 * (p - 2)) relative to the quotient.
    let rows_high = x.len() - (nd - 2);
    tmp[..rows_high.next_multiple_of(4) + 2].fill(0);
    for i in (0..rows_high).step_by(4) {
        let len = (i + 4).min(nq + 2);
        let from = FRONT + smu - 4 - i;
        let carry = rows(
            std::array::from_fn(|w| limb(nd - 2 + i + w)),
            &lv.mu[from..from + len + 3],
            &mut tmp[..len],
        );
        if len == i + 4 {
            tmp[len] = carry as u64;
            tmp[len + 1] = (carry >> 64) as u64;
        }
    }
    quo.fill(0);
    quo[..nq].copy_from_slice(&tmp[2..nq + 2]);
    // x - q * G^M modulo 2^(64 * (nd + 1)). The true value is below 2 G^M.
    tmp[..nd + 1].fill(0);
    if nq < 4 {
        for (i, &q) in quo[..nq].iter().enumerate() {
            row(q, &lv.d[FRONT..FRONT + nd + 1 - i], &mut tmp[i..nd + 1]);
        }
    } else {
        for i in (0..nq).step_by(4) {
            rows(
                std::array::from_fn(|w| if i + w < nq { quo[i + w] } else { 0 }),
                &lv.d[FRONT - 3..FRONT + nd - i + 1],
                &mut tmp[i..nd + 1],
            );
        }
    }
    // The second chain subtracts G^M once more. Its final borrow tells
    // whether the first difference was already below G^M.
    let d = &lv.d[FRONT..FRONT + nd];
    let (mut b1, mut b2) = (false, false);
    for (k, ((out, alt), &s)) in tmp[..nd].iter_mut().zip(rem.iter_mut()).zip(d).enumerate() {
        let v;
        (v, b1) = limb(k).borrowing_sub(*out, b1);
        (*alt, b2) = v.borrowing_sub(s, b2);
        *out = v;
    }
    let top = limb(nd).wrapping_sub(tmp[nd]).wrapping_sub(u64::from(b1));
    let keep = 0u64.wrapping_sub(u64::from(top < u64::from(b2)));
    for (out, &v) in rem[..nd].iter_mut().zip(&tmp[..nd]) {
        *out ^= (*out ^ v) & keep;
    }
    let mut carry = !keep & 1;
    for v in quo[..nq].iter_mut() {
        let (sum, c) = v.overflowing_add(carry);
        *v = sum;
        carry = u64::from(c);
    }
}
/// The remainder tree of base B and encoding length L.
struct Tree<const B: u32, const L: usize>;
impl<const B: u32, const L: usize> Tree<B, L> {
    const PLAN: Plan = plan(B, L);
    const BITS: usize = group_bits(B);
    /// Limbs that hold any value below `G^c`.
    const fn limbs(c: usize) -> usize {
        limbs(Self::BITS, c)
    }
    /// Slot width of a node at the level whose nodes hold `LEAF << l` groups.
    const fn width(l: usize) -> usize {
        if l < Self::PLAN.levels {
            Self::PLAN.level[l].nd
        } else {
            Self::limbs(Self::PLAN.count)
        }
    }
    /// Splits every node of level `LV + 1`. Each instance sees its lengths
    /// as constants. Returns whether the level exists.
    #[inline(always)]
    fn descend<const LV: usize>(
        src: &[u64; ROW],
        dst: &mut [u64; ROW],
        tmp: &mut [u64; WIDE + 8],
    ) -> bool {
        let plan = const { &Self::PLAN };
        if LV >= plan.levels {
            return false;
        }
        let m = LEAF << LV;
        let (ws, wd) = (Self::width(LV + 1), Self::width(LV));
        for t in 0..plan.count.div_ceil(2 * m) {
            let c = (plan.count - 2 * m * t).min(2 * m);
            let x = &src[t * ws..][..ws];
            let out = &mut dst[2 * t * wd..];
            if c > m {
                let (rem, quo) = out.split_at_mut(wd);
                let nq = Self::limbs(c - m).min(wd);
                split(
                    &x[..Self::limbs(c).min(ws)],
                    &plan.level[LV],
                    nq,
                    rem,
                    &mut quo[..wd],
                    tmp,
                );
            } else {
                out[..wd].copy_from_slice(&x[..wd]);
            }
        }
        true
    }
}
/// Unpacks N digits. The flag tells whether the integer was below `B^N`,
/// that is, whether `buf` is the canonical encoding of the digits.
pub(crate) fn unpack<const B: u32, const L: usize>(buf: &[u8; L]) -> (Wipe<i32, N>, bool) {
    let (k, g) = const { group(B) };
    let s = g.leading_zeros();
    let d = g << s;
    let inv = const { (u128::MAX / ((group(B).1 << group(B).1.leading_zeros()) as u128)) as u64 };
    let count = const { Tree::<B, L>::PLAN.count };
    let mut a = Wipe::new([0u64; ROW]);
    let mut b = Wipe::new([0u64; ROW]);
    let mut tmp = Wipe::new([0u64; WIDE + 8]);
    let (whole, tail) = buf.as_chunks::<8>();
    for (limb, bytes) in a.iter_mut().zip(whole) {
        *limb = u64::from_le_bytes(*bytes);
    }
    let mut last = [0; 8];
    last[..tail.len()].copy_from_slice(tail);
    a[whole.len()] = u64::from_le_bytes(last);
    // The levels alternate between the two buffers.
    let mut flipped = false;
    macro_rules! descend {
        ($($l:literal)*) => {$(
            let (src, dst) = if flipped { (&*b, &mut *a) } else { (&*a, &mut *b) };
            flipped ^= Tree::<B, L>::descend::<$l>(src, dst, &mut tmp);
        )*};
    }
    descend!(4 3 2 1 0);
    let src = if flipped { &mut b } else { &mut a };
    // Long division of all leaves in step. Remainders stay shifted left by s.
    let leaves = count.div_ceil(LEAF);
    let wide = const { Tree::<B, L>::width(0) };
    let mut groups = Wipe::new([0u64; LEAVES * LEAF]);
    for pass in 0..LEAF - 1 {
        let used = Tree::<B, L>::limbs(LEAF - pass).min(wide);
        let mut rem = [0u64; LEAVES];
        for i in (0..used).rev() {
            for (t, r) in rem[..leaves].iter_mut().enumerate() {
                let x = src[t * wide + i];
                (src[t * wide + i], *r) = div_limb(*r | (x >> (64 - s)), x << s, d, inv);
            }
        }
        for (t, r) in rem[..leaves].iter().enumerate() {
            groups[t * LEAF + pass] = r >> s;
        }
    }
    for t in 0..leaves {
        groups[t * LEAF + LEAF - 1] = src[t * wide];
    }
    // Each group is cut into pieces below 2^32 holding h digits, and the
    // pieces give up their digits side by side in 32-bit lanes.
    let (h, cut) = const { piece(B) };
    let cut = u64::from(cut);
    let cut_recip = const { u64::MAX / piece(B).1 as u64 };
    let base_recip = const { u32::MAX / B };
    let pieces = const { group(B).0.div_ceil(piece(B).0) };
    let total = leaves * LEAF * pieces;
    let mut piece = Wipe::new([0u32; PIECES]);
    for (i, &group) in groups[..leaves * LEAF].iter().enumerate() {
        let mut rest = group;
        for p in piece[i * pieces..][..pieces].iter_mut() {
            let low;
            (rest, low) = divrem_u64(rest, cut, cut_recip);
            *p = low as u32;
        }
    }
    let mut spread = Wipe::new([0u32; SPREAD]);
    for j in 0..h {
        let row = &mut spread[j * total..][..total];
        for (d, p) in row.iter_mut().zip(piece[..total].iter_mut()) {
            (*p, *d) = divrem_u32(*p, B, base_recip);
        }
    }
    // The digits at and above N are zero exactly for a canonical encoding.
    let mut digits = Wipe::new([0; N]);
    let mut overflow = 0;
    for i in 0..leaves * LEAF {
        for p in 0..pieces {
            for j in 0..h.min(k - p * h) {
                let v = spread[j * total + i * pieces + p];
                match digits.get_mut(i * k + p * h + j) {
                    Some(d) => *d = v as i32,
                    None => overflow |= v,
                }
            }
        }
    }
    (digits, overflow == 0)
}
#[cfg(test)]
mod tests {
    use super::*;
    /// Digits by repeated short division of the whole integer.
    fn reference<const B: u32, const L: usize>(buf: &[u8; L]) -> (Poly, bool) {
        let mut limbs: Vec<u8> = buf.to_vec();
        let mut digits = [0; N];
        for d in digits.iter_mut() {
            let mut rem = 0;
            for v in limbs.iter_mut().rev() {
                let t = (rem << 8) | u32::from(*v);
                *v = (t / B) as u8;
                rem = t % B;
            }
            *d = rem as i32;
        }
        (digits, limbs.iter().all(|&v| v == 0))
    }
    fn check<const B: u32, const L: usize>() {
        let (k, _) = group(B);
        let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ u64::from(B);
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let compare = |buf: &[u8; L]| {
            let (want, canonical) = reference::<B, L>(buf);
            let (got, flag) = unpack::<B, L>(buf);
            assert!(*got == want && flag == canonical, "base {B}");
        };
        compare(&[0; L]);
        compare(&[0xff; L]);
        for round in 0..60 {
            let mut buf = [0; L];
            for v in buf.iter_mut() {
                *v = next() as u8;
            }
            // Clears up to all eight top bits. A shift by the full width
            // is spelled out, since `>>` overflows there.
            buf[L - 1] = buf[L - 1].checked_shr((round % 9) as u32).unwrap_or(0);
            compare(&buf);
            // Digit patterns that are zero or maximal below a tree
            // boundary put a division on either side of its correction.
            let cut = (k << (round % 8)).min(N);
            let low = round / 8 % 2 == 0;
            let fill = [0, B as i32 - 1][round / 16 % 2];
            let p: Poly = std::array::from_fn(|i| {
                if (i < cut) == low {
                    fill
                } else {
                    (next() % u64::from(B)) as i32
                }
            });
            let mut buf = pack::<B, L>(&p);
            let (digits, canonical) = unpack::<B, L>(&buf);
            assert!(*digits == p && canonical, "base {B}");
            // One above, the integer itself and one below.
            for step in [1u8, 0xff, 0xff] {
                let wrapped = if step == 1 { 0 } else { 0xff };
                for v in buf.iter_mut() {
                    *v = v.wrapping_add(step);
                    if *v != wrapped {
                        break;
                    }
                }
                compare(&buf);
            }
        }
    }
    #[test]
    fn power_is_one_above_the_largest_encoding() {
        fn check<const B: u32, const L: usize>() {
            // Packing the largest digits gives B^N - 1.
            let mut bound = pack::<B, L>(&[B as i32 - 1; N]).to_vec();
            for v in bound.iter_mut() {
                *v = v.wrapping_add(1);
                if *v != 0 {
                    break;
                }
            }
            assert_eq!(bound, power::<L>(B), "base {B}");
        }
        check::<{ super::super::Q as u32 }, { bytes(super::super::Q as u32) }>();
        check::<{ super::super::Q2 as u32 }, { bytes(super::super::Q2 as u32) }>();
        check::<12, { bytes(12) }>();
    }
    #[test]
    fn unpack_matches_short_division() {
        check::<{ super::super::Q as u32 }, { bytes(super::super::Q as u32) }>();
        check::<{ super::super::Q2 as u32 }, { bytes(super::super::Q2 as u32) }>();
        check::<4, { bytes(4) }>();
        check::<12, { bytes(12) }>();
        check::<256, { bytes(256) }>();
        check::<768, { bytes(768) }>();
        check::<600, { bytes(600) }>();
    }
}
