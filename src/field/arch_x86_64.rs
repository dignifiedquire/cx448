//! Arithmetic modulo `p = 2^448 - 2^224 - 1` on eight limbs of 56 bits, with additions that do
//! not carry.
//!
//! The functions follow libdecaf (`src/p448/arch_x86_64/f_impl.c` and `f_impl.h`, Copyright (c)
//! 2014 Cryptography Research, Inc., MIT License), except for [`mul`]. It takes the order of
//! the products from `arch_ref64`, which compiles to faster code than the order of
//! `arch_x86_64`.

use core::array;

/// The low 56 bits of a limb.
const MASK: u64 = (1 << 56) - 1;

/// The limbs of `p = 2^448 - 2^224 - 1`, RFC 7748, section 4.2.
pub(super) const MODULUS: Limbs = [MASK, MASK, MASK, MASK, MASK - 1, MASK, MASK, MASK];

/// Limbs of 56 bits in little-endian order, with the value `sum(limb[i] * 2^(56 * i))`.
pub(super) type Limbs = [Word; 8];

/// A limb.
pub(super) type Word = u64;

/// Twice the width of a limb.
pub(super) type DoubleWord = u128;

/// Twice the width of a limb, signed.
pub(super) type SignedDoubleWord = i128;

/// The bits of a limb.
pub(super) const LIMB_BITS: u32 = 56;

/// The limbs of the additive identity.
pub(super) const ZERO: Limbs = [0; 8];

/// The limbs of the multiplicative identity.
pub(super) const ONE: Limbs = [1, 0, 0, 0, 0, 0, 0, 0];

/// Unreduced additions an operand of [`mul`] tolerates, `GF_HEADROOM` of libdecaf.
pub(super) const HEADROOM: u32 = 60;

/// Returns the limbs of eight limbs of 56 bits.
pub(super) const fn literal(limbs: [u64; 8]) -> Limbs {
    limbs
}

/// Returns whether every limb is below `2^bits`.
fn is_below(a: &Limbs, bits: u32) -> bool {
    a.iter().all(|limb| limb >> bits == 0)
}

#[inline(always)]
fn widen(a: u64, b: u64) -> u128 {
    u128::from(a) * u128::from(b)
}

#[allow(clippy::cast_possible_truncation, reason = "the mask keeps 56 bits")]
#[inline(always)]
fn low(x: u128) -> u64 {
    (x as u64) & MASK
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "the callers bound the value"
)]
#[inline(always)]
fn word(x: u128) -> u64 {
    x as u64
}

/// Returns `a + b` without carrying.
#[inline]
pub(super) fn add_raw(a: &Limbs, b: &Limbs) -> Limbs {
    array::from_fn(|i| a[i].wrapping_add(b[i]))
}

/// Returns `a - b` limb by limb, to be followed by [`bias`].
#[inline]
pub(super) fn sub_raw(a: &Limbs, b: &Limbs) -> Limbs {
    array::from_fn(|i| a[i].wrapping_sub(b[i]))
}

/// Returns `a + amt * p`.
#[inline]
pub(super) fn bias(a: &Limbs, amt: u32) -> Limbs {
    let co1 = MASK * u64::from(amt);
    let co2 = co1 - u64::from(amt);
    array::from_fn(|i| a[i].wrapping_add(if i == 4 { co2 } else { co1 }))
}

/// Returns `a` with every limb below `2^56 + 2^8`.
#[inline]
pub(super) fn weak_reduce(a: &Limbs) -> Limbs {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = *a;
    let top = a7 >> 56;
    let a4 = a4 + top;
    [
        (a0 & MASK) + top,
        (a1 & MASK) + (a0 >> 56),
        (a2 & MASK) + (a1 >> 56),
        (a3 & MASK) + (a2 >> 56),
        (a4 & MASK) + (a3 >> 56),
        (a5 & MASK) + (a4 >> 56),
        (a6 & MASK) + (a5 >> 56),
        (a7 & MASK) + (a6 >> 56),
    ]
}

/// Returns `a * b`.
#[inline]
pub(super) fn mul(a: &Limbs, b: &Limbs) -> Limbs {
    debug_assert!(is_below(a, 60) && is_below(b, 60));
    let [a0, a1, a2, a3, a4, a5, a6, a7] = *a;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = *b;

    // With phi = 2^224 and phi^2 = phi + 1, the product of a = al + ah * phi and b is
    // (al * bl + ah * bh) + ((al + ah) * (bl + bh) - al * bl) * phi.
    let (aa0, aa1, aa2, aa3) = (a0 + a4, a1 + a5, a2 + a6, a3 + a7);
    let (bb0, bb1, bb2, bb3) = (b0 + b4, b1 + b5, b2 + b6, b3 + b7);
    let (bbb1, bbb2, bbb3) = (bb1 + b5, bb2 + b6, bb3 + b7);

    let t = widen(a0, b0) + widen(a1, b7) + widen(a2, b6) + widen(a3, b5);
    let high = widen(aa0, bb0) + widen(aa1, bbb3) + widen(aa2, bbb2) + widen(aa3, bbb1) - t;
    let low_ = widen(a4, b4) + widen(a5, bb3) + widen(a6, bb2) + widen(a7, bb1) + t;
    let (c0, c4) = (low(low_), low(high));
    let (low_, high) = (low_ >> 56, high >> 56);

    let t = widen(a0, b1) + widen(a1, b0) + widen(a2, b7) + widen(a3, b6);
    let high = high + widen(aa0, bb1) + widen(aa1, bb0) + widen(aa2, bbb3) + widen(aa3, bbb2) - t;
    let low_ = low_ + widen(a4, b5) + widen(a5, b4) + widen(a6, bb3) + widen(a7, bb2) + t;
    let (c1, c5) = (low(low_), low(high));
    let (low_, high) = (low_ >> 56, high >> 56);

    let t = widen(a0, b2) + widen(a1, b1) + widen(a2, b0) + widen(a3, b7);
    let high = high + widen(aa0, bb2) + widen(aa1, bb1) + widen(aa2, bb0) + widen(aa3, bbb3) - t;
    let low_ = low_ + widen(a4, b6) + widen(a5, b5) + widen(a6, b4) + widen(a7, bb3) + t;
    let (c2, c6) = (low(low_), low(high));
    let (low_, high) = (low_ >> 56, high >> 56);

    let t = widen(a0, b3) + widen(a1, b2) + widen(a2, b1) + widen(a3, b0);
    let high = high + widen(aa0, bb3) + widen(aa1, bb2) + widen(aa2, bb1) + widen(aa3, bb0) - t;
    let low_ = low_ + widen(a4, b7) + widen(a5, b6) + widen(a6, b5) + widen(a7, b4) + t;
    let (c3, c7) = (low(low_), low(high));
    let (low_, high) = (low_ >> 56, high >> 56);

    // The carry out of the top is worth phi + 1.
    let low_ = low_ + high + u128::from(c4);
    let high = high + u128::from(c0);
    let (c4, c0) = (low(low_), low(high));
    let (c5, c1) = (c5 + word(low_ >> 56), c1 + word(high >> 56));

    [c0, c1, c2, c3, c4, c5, c6, c7]
}

/// Returns `a * a`.
#[inline(always)]
pub(super) fn sqr(a: &Limbs) -> Limbs {
    debug_assert!(is_below(a, 60));
    let [a0, a1, a2, a3, a4, a5, a6, a7] = *a;
    let (aa0, aa1, aa2, aa3) = (a0 + a4, a1 + a5, a2 + a6, a3 + a7);

    // An intermediate value of an accumulator may be negative, so they wrap.
    let t = widen(a0, a3) + widen(a1, a2);
    let acc0 = (widen(aa0, aa3) + widen(aa1, aa2)).wrapping_sub(t);
    let acc1 = widen(a4, a7) + widen(a5, a6) + t;

    let c3 = (word(acc1) << 1) & MASK;
    let c7 = (word(acc0) << 1) & MASK;
    let (acc0, acc1) = (acc0 >> 55, acc1 >> 55);

    let acc0 = acc0 + widen(2 * aa1, aa3) + widen(aa2, aa2);
    let acc1 = acc1 + widen(2 * a5, a7) + acc0;
    let acc0 = acc0.wrapping_sub(widen(2 * a1, a3));
    let acc1 = acc1 + widen(a6, a6);

    let t = widen(a0, a0);
    let acc1 = acc1.wrapping_sub(t);
    let acc0 = acc0.wrapping_add(t);

    let acc0 = acc0.wrapping_sub(widen(a2, a2)).wrapping_add(widen(a4, a4));
    let acc1 = acc1.wrapping_add(widen(aa0, aa0));

    let (c0, c4) = (low(acc0), low(acc1));
    let (acc0, acc1) = (acc0 >> 56, acc1 >> 56);

    let t = widen(2 * aa2, aa3);
    let acc0 = acc0.wrapping_sub(widen(2 * a2, a3)).wrapping_add(t);
    let acc1 = acc1 + widen(2 * a6, a7) + t;

    let t = widen(2 * a0, a1);
    let acc1 = (acc1 + widen(2 * aa0, aa1)).wrapping_sub(t);
    let acc0 = acc0.wrapping_add(widen(2 * a4, a5)).wrapping_add(t);

    let (c1, c5) = (low(acc0), low(acc1));
    let (acc0, acc1) = (acc0 >> 56, acc1 >> 56);

    let t = widen(aa3, aa3);
    let acc0 = acc0.wrapping_sub(widen(a3, a3)).wrapping_add(t);
    let acc1 = acc1 + widen(a7, a7) + t;

    let t = widen(2 * a0, a2) + widen(a1, a1);
    let acc1 = (acc1 + widen(2 * aa0, aa2) + widen(aa1, aa1)).wrapping_sub(t);
    let acc0 = acc0
        .wrapping_add(widen(2 * a4, a6) + widen(a5, a5))
        .wrapping_add(t);

    let (c2, c6) = (low(acc0), low(acc1));
    let (acc0, acc1) = (acc0 >> 56, acc1 >> 56);

    let acc0 = acc0 + u128::from(c3);
    let acc1 = acc1 + u128::from(c7);
    let (c3, c7) = (low(acc0), low(acc1));
    let (acc0, acc1) = (word(acc0 >> 56), word(acc1 >> 56));

    [c0 + acc1, c1, c2, c3, c4 + acc0 + acc1, c5, c6, c7]
}

/// Returns `a * b`.
#[inline]
pub(super) fn mulw_unsigned(a: &Limbs, b: u32) -> Limbs {
    debug_assert!(is_below(a, 60));
    let [a0, a1, a2, a3, a4, a5, a6, a7] = *a;
    let b = u64::from(b);

    let acc0 = widen(b, a0);
    let acc4 = widen(b, a4);
    let (c0, c4) = (low(acc0), low(acc4));
    let acc0 = (acc0 >> 56) + widen(b, a1);
    let acc4 = (acc4 >> 56) + widen(b, a5);
    let (c1, c5) = (low(acc0), low(acc4));
    let acc0 = (acc0 >> 56) + widen(b, a2);
    let acc4 = (acc4 >> 56) + widen(b, a6);
    let (c2, c6) = (low(acc0), low(acc4));
    let acc0 = (acc0 >> 56) + widen(b, a3);
    let acc4 = (acc4 >> 56) + widen(b, a7);
    let (c3, c7) = (low(acc0), low(acc4));
    let (acc0, acc4) = (acc0 >> 56, acc4 >> 56);

    // The carry out of the top is worth phi + 1.
    let acc0 = acc0 + acc4 + u128::from(c4);
    let acc4 = acc4 + u128::from(c0);
    let (c4, c0) = (low(acc0), low(acc4));

    [
        c0,
        c1 + word(acc4 >> 56),
        c2,
        c3,
        c4,
        c5 + word(acc0 >> 56),
        c6,
        c7,
    ]
}

/// The bits of a limb of 56 bits that a multiplication accepts.
#[cfg(test)]
pub(super) const LOOSE: u32 = 60;

/// The bound of the limbs a multiplication accepts.
#[cfg(test)]
pub(super) const LIMB_BOUND: Word = 1 << LOOSE;

/// The largest factor the GCD passes to [`mulw_unsigned`].
#[cfg(test)]
pub(super) const MAX_FACTOR: u32 = 1 << 31;

/// Returns `a` as limbs of 56 bits.
#[cfg(test)]
pub(super) fn limbs56(a: &Limbs) -> [u64; 8] {
    *a
}
