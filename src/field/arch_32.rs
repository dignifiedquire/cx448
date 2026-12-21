//! Arithmetic modulo `p = 2^448 - 2^224 - 1` on sixteen limbs of 28 bits.
//!
//! The functions follow `src/p448/arch_32/f_impl.c` and `f_impl.h` of libdecaf
//! (Copyright (c) 2014-2016 Cryptography Research, Inc., MIT License).

use core::array;

/// A limb.
pub(super) type Word = u32;

/// Twice the width of a limb.
pub(super) type DoubleWord = u64;

/// Twice the width of a limb, signed.
pub(super) type SignedDoubleWord = i64;

/// Limbs of 28 bits in little-endian order, with the value `sum(limb[i] * 2^(28 * i))`.
pub(super) type Limbs = [Word; 16];

/// The bits of a limb.
pub(super) const LIMB_BITS: u32 = 28;

/// The low 28 bits of a limb.
const MASK: Word = (1 << 28) - 1;

/// The limbs of `p = 2^448 - 2^224 - 1`, RFC 7748, section 4.2.
pub(super) const MODULUS: Limbs = {
    let mut limbs = [MASK; 16];
    limbs[8] = MASK - 1;
    limbs
};

/// The limbs of the additive identity.
pub(super) const ZERO: Limbs = [0; 16];

/// The limbs of the multiplicative identity.
pub(super) const ONE: Limbs = {
    let mut limbs = [0; 16];
    limbs[0] = 1;
    limbs
};

/// Unreduced additions an operand of [`mul`] tolerates, `GF_HEADROOM` of libdecaf.
pub(super) const HEADROOM: u32 = 2;

/// Returns the limbs of eight limbs of 56 bits.
#[allow(clippy::cast_possible_truncation, reason = "each half has 28 bits")]
pub(super) const fn literal(limbs: [u64; 8]) -> Limbs {
    let mut out = [0; 16];
    let mut i = 0;
    while i < 8 {
        out[2 * i] = (limbs[i] & ((1 << 28) - 1)) as Word;
        out[2 * i + 1] = (limbs[i] >> 28) as Word;
        i += 1;
    }
    out
}

#[inline(always)]
fn widemul(a: Word, b: Word) -> DoubleWord {
    DoubleWord::from(a) * DoubleWord::from(b)
}

#[allow(clippy::cast_possible_truncation, reason = "the mask keeps 28 bits")]
#[inline(always)]
fn low(x: DoubleWord) -> Word {
    (x as Word) & MASK
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "the callers bound the value"
)]
#[inline(always)]
fn word(x: DoubleWord) -> Word {
    x as Word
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
    let co1 = MASK * amt;
    let co2 = co1 - amt;
    array::from_fn(|i| a[i].wrapping_add(if i == 8 { co2 } else { co1 }))
}

/// Returns `a` with every limb below `2^28 + 2^4`.
#[inline]
pub(super) fn weak_reduce(a: &Limbs) -> Limbs {
    let tmp = a[15] >> 28;
    let mut a = *a;
    a[8] += tmp;
    let mut i = 15;
    while i > 0 {
        a[i] = (a[i] & MASK) + (a[i - 1] >> 28);
        i -= 1;
    }
    a[0] = (a[0] & MASK) + tmp;
    a
}

/// Returns `a * b`.
pub(super) fn mul(a: &Limbs, b: &Limbs) -> Limbs {
    let mut c = [0; 16];

    let (mut accum0, mut accum1): (DoubleWord, DoubleWord) = (0, 0);

    let aa: [Word; 8] = array::from_fn(|i| a[i] + a[i + 8]);
    let bb: [Word; 8] = array::from_fn(|i| b[i] + b[i + 8]);

    // An intermediate value of an accumulator may be negative, so they wrap.
    for j in 0..8 {
        let mut accum2: DoubleWord = 0;

        for i in 0..=j {
            accum2 = accum2.wrapping_add(widemul(a[j - i], b[i]));
            accum1 = accum1.wrapping_add(widemul(aa[j - i], bb[i]));
            accum0 = accum0.wrapping_add(widemul(a[8 + j - i], b[8 + i]));
        }

        accum1 = accum1.wrapping_sub(accum2);
        accum0 = accum0.wrapping_add(accum2);
        accum2 = 0;

        for i in j + 1..8 {
            accum0 = accum0.wrapping_sub(widemul(a[8 + j - i], b[i]));
            accum2 = accum2.wrapping_add(widemul(aa[8 + j - i], bb[i]));
            accum1 = accum1.wrapping_add(widemul(a[16 + j - i], b[8 + i]));
        }

        accum1 = accum1.wrapping_add(accum2);
        accum0 = accum0.wrapping_add(accum2);

        c[j] = low(accum0);
        c[j + 8] = low(accum1);

        accum0 >>= 28;
        accum1 >>= 28;
    }

    accum0 += accum1;
    accum0 += DoubleWord::from(c[8]);
    accum1 += DoubleWord::from(c[0]);
    c[8] = low(accum0);
    c[0] = low(accum1);

    accum0 >>= 28;
    accum1 >>= 28;
    c[9] += word(accum0);
    c[1] += word(accum1);
    c
}

/// Returns `a * b`, for `b` below `2^28`.
pub(super) fn mulw_unsigned(a: &Limbs, b: u32) -> Limbs {
    debug_assert!(b < 1 << 28);

    let mut c = [0; 16];

    let (mut accum0, mut accum8): (DoubleWord, DoubleWord) = (0, 0);

    for i in 0..8 {
        accum0 += widemul(b, a[i]);
        accum8 += widemul(b, a[i + 8]);

        c[i] = low(accum0);
        accum0 >>= 28;
        c[i + 8] = low(accum8);
        accum8 >>= 28;
    }

    accum0 += accum8 + DoubleWord::from(c[8]);
    c[8] = low(accum0);
    c[9] += word(accum0 >> 28);

    accum8 += DoubleWord::from(c[0]);
    c[0] = low(accum8);
    c[1] += word(accum8 >> 28);
    c
}

/// Returns `a * a`.
pub(super) fn sqr(a: &Limbs) -> Limbs {
    // Performs better with a dedicated square
    mul(a, a)
}

/// The bits of a limb of 56 bits that a multiplication accepts.
#[cfg(test)]
pub(super) const LOOSE: u32 = 57;

/// [`HEADROOM`] times the bound of a limb after [`weak_reduce`].
#[cfg(test)]
pub(super) const LIMB_BOUND: Word = HEADROOM * ((1 << 28) + (1 << 4));

/// The largest factor [`mulw_unsigned`] accepts.
#[cfg(test)]
pub(super) const MAX_FACTOR: u32 = (1 << 28) - 1;

/// Returns `a` as limbs of 56 bits.
#[cfg(test)]
pub(super) fn limbs56(a: &Limbs) -> [u64; 8] {
    array::from_fn(|i| u64::from(a[2 * i]) + (u64::from(a[2 * i + 1]) << 28))
}
