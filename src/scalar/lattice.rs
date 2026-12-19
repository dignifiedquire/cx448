//! Scalars as fractions of two integers of half the length, by lattice basis reduction in
//! dimension two. The time of every function here depends on its inputs.
//!
//! The algorithm is Algorithm 4 of Pornin, "Optimized lattice basis reduction in dimension 2,
//! and fast Schnorr and EdDSA signature verification" (2020), with words dropped as in its
//! section 3. The steps on words follow crrl (`src/backend/w64/lagrange.rs`, Copyright (c)
//! 2022 Thomas Pornin, MIT License). crrl runs until the inner product stops shrinking. This
//! module leaves at line 9 of the algorithm.

#![allow(
    clippy::cast_possible_truncation,
    reason = "a product is taken apart into two words, and a count of words fits any integer"
)]

#[cfg(test)]
mod tests;

use core::mem;

use super::{SC_P, SCALAR_BITS, Scalar};

/// The words of 64 bits of a scalar.
const SCALAR_WORDS: usize = 7;

/// The words of a squared norm or of an inner product.
const NORM_WORDS: usize = 2 * SCALAR_WORDS;

/// The words holding the `r = 225` bits of a coordinate, Algorithm 4, line 2.
const COORDINATE_WORDS: usize = 4;

/// The bits of a squared norm ending the reduction, `t = len(l) + 1` of Algorithm 4, line 2.
const TARGET_BITS: u32 = SCALAR_BITS as u32 + 1;

/// The steps after which the reduction gives up. Section 2.4 of the paper bounds the iterations
/// of its Algorithm 3 by `1 + 4 * ceil(log2 l)`.
const MAX_STEPS: u32 = 1 + 4 * SCALAR_BITS as u32;

/// A signed integer below `2^224` in absolute value.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ShortInteger {
    /// Whether the integer is below zero.
    pub(crate) is_negative: bool,
    /// The absolute value.
    pub(crate) abs: Scalar,
}

impl ShortInteger {
    /// Returns the integer with the given words in two's complement, in little-endian order.
    fn from_words(words: &[u64; COORDINATE_WORDS]) -> Self {
        let is_negative = is_negative(words);
        let mut abs = *words;
        if is_negative {
            abs = [0; COORDINATE_WORDS];
            shift_and_add(&mut abs, words, 0, true);
        }
        Self {
            is_negative,
            abs: Scalar::literal([abs[0], abs[1], abs[2], abs[3], 0, 0, 0]),
        }
    }
}

/// Returns `scalar` in words of 64 bits, in little-endian order.
fn to_words(scalar: &Scalar) -> [u64; SCALAR_WORDS] {
    let mut words = [0; SCALAR_WORDS];
    for (word, bytes) in words.iter_mut().zip(scalar.encode().as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    words
}

/// Returns `a * b`.
fn mul(a: &[u64; SCALAR_WORDS], b: &[u64; SCALAR_WORDS]) -> [u64; NORM_WORDS] {
    let mut product = [0; NORM_WORDS];
    for (i, &aw) in a.iter().enumerate() {
        let mut carry = 0;
        for (j, &bw) in b.iter().enumerate() {
            let sum =
                u128::from(aw) * u128::from(bw) + u128::from(product[i + j]) + u128::from(carry);
            product[i + j] = sum as u64;
            carry = (sum >> 64) as u64;
        }
        product[i + SCALAR_WORDS] = carry;
    }
    product
}

/// Returns whether `x` in two's complement is below zero.
fn is_negative(x: &[u64]) -> bool {
    x[x.len() - 1] >> 63 == 1
}

/// Returns `len(x)` of section 2.1 for `x` in two's complement: the bits of `x` for `x` of
/// zero or more, and those of `-x - 1` below zero.
fn bit_length(x: &[u64]) -> u32 {
    let sign = if is_negative(x) { u64::MAX } else { 0 };
    for (i, &word) in x.iter().enumerate().rev() {
        let word = word ^ sign;
        if word != 0 {
            return 64 * (i as u32 + 1) - word.leading_zeros();
        }
    }
    0
}

/// Adds `rhs * 2^shift` to `acc`, or subtracts it if `is_negated` is set, modulo
/// `2^(64 * acc.len())`. `rhs` has the length of `acc`.
fn shift_and_add(acc: &mut [u64], rhs: &[u64], shift: u32, is_negated: bool) {
    let (words, bits) = ((shift / 64) as usize, shift % 64);
    // A subtraction adds the complement and one.
    let flip = if is_negated { u64::MAX } else { 0 };
    let mut carry = is_negated;
    let mut below = 0;
    for i in words..acc.len() {
        let word = rhs[i - words];
        let shifted = (word << bits) | below;
        below = (word >> 1) >> (63 - bits);
        let (sum, carry1) = acc[i].overflowing_add(shifted ^ flip);
        let (sum, carry2) = sum.overflowing_add(u64::from(carry));
        acc[i] = sum;
        carry = carry1 | carry2;
    }
}

/// Returns `c0` and `c1` with `c0 = c1 * k` modulo the group order, `c1` not zero and
/// `c0^2 + c1^2` below `2^447`, or none if the reduction does not end within the steps the
/// paper allows. The time depends on `k`.
pub(crate) fn split_non_secret(k: &Scalar) -> Option<(ShortInteger, ShortInteger)> {
    split_within(k, MAX_STEPS)
}

/// Returns the result of [`split_non_secret`] with at most `max_steps` steps.
fn split_within(k: &Scalar, max_steps: u32) -> Option<(ShortInteger, ShortInteger)> {
    let (l, k) = (to_words(&SC_P), to_words(k));

    // The basis is `u = (l, 0)` and `v = (k, 1)`. Its coordinates are kept modulo `2^256`.
    let (mut u0, mut u1) = ([l[0], l[1], l[2], l[3]], [0; COORDINATE_WORDS]);
    let (mut v0, mut v1) = ([k[0], k[1], k[2], k[3]], [1, 0, 0, 0]);
    let mut norm_u = mul(&l, &l);
    let mut norm_v = mul(&k, &k);
    let mut one = [0; NORM_WORDS];
    one[0] = 1;
    shift_and_add(&mut norm_v, &one, 0, false);
    let mut inner = mul(&l, &k);

    // The words in use. The larger norm bounds the other norm and the inner product.
    let mut len = NORM_WORDS;
    for _ in 0..=max_steps {
        if norm_u[..len].iter().rev().lt(norm_v[..len].iter().rev()) {
            mem::swap(&mut u0, &mut v0);
            mem::swap(&mut u1, &mut v1);
            mem::swap(&mut norm_u, &mut norm_v);
        }

        // A word is dropped once the larger norm leaves it and the sign bit below it free.
        while (bit_length(&norm_u[..len]) as usize) < 64 * (len - 1) {
            len -= 1;
        }

        let norm_v_bits = bit_length(&norm_v[..len]);
        if norm_v_bits <= TARGET_BITS {
            return Some((ShortInteger::from_words(&v0), ShortInteger::from_words(&v1)));
        }

        let shift = bit_length(&inner[..len]).saturating_sub(norm_v_bits);
        let is_negated = !is_negative(&inner[..len]);
        shift_and_add(&mut u0, &v0, shift, is_negated);
        shift_and_add(&mut u1, &v1, shift, is_negated);
        shift_and_add(&mut norm_u[..len], &norm_v[..len], 2 * shift, false);
        shift_and_add(&mut norm_u[..len], &inner[..len], shift + 1, is_negated);
        shift_and_add(&mut inner[..len], &norm_v[..len], shift, is_negated);
    }
    None
}
