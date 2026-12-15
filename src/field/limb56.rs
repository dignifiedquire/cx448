//! Arithmetic modulo `p = 2^448 - 2^224 - 1` on eight limbs of 56 bits.
//!
//! The multiplication and the squaring follow `gf_mul` and `gf_sqr` of libdecaf
//! (`src/p448/arch_ref64/f_impl.c`, Copyright (c) 2014 Cryptography Research, Inc., MIT License).

/// The low 56 bits of a limb.
const MASK: u64 = (1 << 56) - 1;

/// The limbs of `p`.
const MODULUS: [u64; 8] = [MASK, MASK, MASK, MASK, MASK - 1, MASK, MASK, MASK];

/// The limbs of `4p`, each at least `2^58 - 8`.
const BIAS: [u64; 8] = [
    4 * MASK,
    4 * MASK,
    4 * MASK,
    4 * MASK,
    4 * MASK - 4,
    4 * MASK,
    4 * MASK,
    4 * MASK,
];

/// Limbs of 56 bits in little-endian order, with the value `sum(limb[i] * 2^(56 * i))`.
///
/// A limb may exceed 56 bits. [`mul`], [`square`] and [`mul_small`] take limbs below `2^60`
/// and return limbs below `2^57`.
pub(super) type Limbs = [u64; 8];

/// The limbs of the additive identity.
pub(super) const ZERO: Limbs = [0; 8];

/// The limbs of the multiplicative identity.
pub(super) const ONE: Limbs = [1, 0, 0, 0, 0, 0, 0, 0];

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
pub(super) fn add(a: &Limbs, b: &Limbs) -> Limbs {
    core::array::from_fn(|i| a[i] + b[i])
}

/// Returns `a - b` with limbs below `2^57`, for limbs of `a` below `2^63` and of `b` below `2^58 - 8`.
#[inline]
pub(super) fn sub(a: &Limbs, b: &Limbs) -> Limbs {
    debug_assert!(is_below(a, 63) && b.iter().zip(BIAS).all(|(b, bias)| *b <= bias));
    weak_reduce(&core::array::from_fn(|i| a[i] + BIAS[i] - b[i]))
}

/// Returns `a` with limbs below `2^56 + 2^8`.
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

/// Returns the limbs of the canonical representative, each below `2^56`.
#[allow(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "the limbs are below 2^57, and the borrow is 0 or -1"
)]
pub(super) fn strong_reduce(a: &Limbs) -> Limbs {
    // The value is below 2p after this.
    let mut a = weak_reduce(a);

    // Subtract p. The borrow is -1 if the value was below p.
    let mut borrow: i64 = 0;
    for (limb, modulus) in a.iter_mut().zip(MODULUS) {
        borrow += *limb as i64 - modulus as i64;
        *limb = (borrow as u64) & MASK;
        borrow >>= 56;
    }

    // Add p back if the subtraction borrowed.
    let mask = borrow as u64;
    let mut carry: u64 = 0;
    for (limb, modulus) in a.iter_mut().zip(MODULUS) {
        carry += *limb + (mask & modulus);
        *limb = carry & MASK;
        carry >>= 56;
    }
    a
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
#[inline]
pub(super) fn square(a: &Limbs) -> Limbs {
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
pub(super) fn mul_small(a: &Limbs, b: u32) -> Limbs {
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

/// Returns the limbs of 56 little-endian bytes.
pub(super) fn from_bytes(bytes: &[u8; 56]) -> Limbs {
    let mut limbs = ZERO;
    for (limb, chunk) in limbs.iter_mut().zip(bytes.chunks_exact(7)) {
        let mut word = [0; 8];
        word[..7].copy_from_slice(chunk);
        *limb = u64::from_le_bytes(word);
    }
    limbs
}

/// Returns the 56 little-endian bytes of the canonical representative.
pub(super) fn to_bytes(a: &Limbs) -> [u8; 56] {
    let limbs = strong_reduce(a);
    let mut bytes = [0; 56];
    for (chunk, limb) in bytes.chunks_exact_mut(7).zip(limbs) {
        chunk.copy_from_slice(&limb.to_le_bytes()[..7]);
    }
    bytes
}
