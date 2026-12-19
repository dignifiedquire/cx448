//! Four field elements side by side in AVX2 registers, the vector backend of the X448 ladder.
//!
//! # Limbs
//!
//! An element has sixteen limbs of 28 bits, as in `arch_32`. Limb `i` of four elements fills one
//! register, element `k` in the low 32 bits of lane `k` of 64 bits. The high 32 bits of a lane
//! are zero outside a multiplication. This is the representation of Nath and Sarkar,
//! "Efficient 4-way vectorizations of the Montgomery ladder" (ePrint 2020/378), section 4,
//! equation (6), and of hp-ecc-vec (`src/eltfp448_4w_redradix.c`, lines 35 to 56). hp-ecc-vec
//! orders its registers as limb 0, 8, 1, 9 and so on. Here the low eight limbs come first.
//!
//! # Lanes
//!
//! The lanes are independent, so the type serves both published arrangements. The ladders of
//! Nath and Sarkar (Algorithm 8) and of Hisil, Egrice and Yassi ("Fast 4 way vectorized ladder
//! for the complete set of Montgomery curves", 2022, Figure 1) put `X2, Z2, X3, Z3` in the
//! lanes. rind (`rind/src/low/x86_64/curve448_ifma.rs`, `tw4_double` and `tw4_add_niels`) and
//! hp-ecc-vec (`src/edwards448.c`, lines 495 to 598) put the coordinates of one twisted
//! Edwards point in them.
//!
//! # Algorithm
//!
//! Each lane holds the values of `arch_32`: `vpmuludq` is its `widemul`, and the additions of
//! limbs wrap at 32 bits as `u32` does. The multiplication is therefore the one of libdecaf
//! (`src/p448/arch_32/f_impl.c`, Copyright (c) 2014-2016 Cryptography Research, Inc., MIT
//! License). It takes one Karatsuba step on `2^448 = 2^224 + 1`, with three products of eight
//! limbs, and carries along two interleaved chains. Nath and Sarkar give the same method in
//! appendix A, equations (8) to (14), and name the chains in section 4.
//!
//! libdecaf and Nath and Sarkar compute a product of eight limbs from 64 limb products. Here
//! a second Karatsuba step on four limbs computes it from 48, so that a multiplication takes
//! 144 `vpmuludq` where theirs takes 192. The columns are the same modulo `2^64`. hp-ecc-vec
//! has the same two steps (`src/eltfp448_4w_redradix.c`, `mul_karat_8x8`). The squaring
//! computes its columns from 108 limb products, as equation (9) and section 6 of Nath and
//! Sarkar do.
//!
//! The ladder step is Algorithm 8 of Nath and Sarkar, the form of their Algorithm 1 for
//! registers. It takes two Hadamard transforms (their Algorithms 5 and 6), two
//! multiplications, a squaring and a multiplication by `(A + 2) / 4` (section 3). Their
//! transforms act on two limbs in a lane of 64 bits. Here they act on one, and the weak
//! reduction of libdecaf takes the place of their shorter chain. The multiplication by the
//! constant adds the products of their step 13 before it carries. Its chain is their `Reduce2`
//! and the one of `gf_mulw_unsigned` of libdecaf (`arch_32/f_impl.c`).
//!
//! The step uses the squares of lanes 2 and 3 only. It computes them from 56 limb products in
//! place of 108, by the arrangement of Nath and Sarkar, section 6. Lanes 0 and 1 take the
//! high limbs of lanes 2 and 3, so that one squaring of eight limbs yields the low and the
//! high square. They then take the sums of the low and the high limbs in reverse order, so that
//! a product of the sums in column `j` of lanes 2 and 3 falls in column `14 - j` of lanes 0
//! and 1.
//!
//! No code is taken from hp-ecc-vec. Its `LICENSE.txt` is BSD-3-Clause, but its Curve448 files
//! carry an LGPL-3.0-or-later header.
//!
//! # Bounds
//!
//! A limb is reduced when it is below `REDUCED`, `2^28 + 2^4`.
//!
//! - `new` needs limbs of 56 bits below `2^60`, so that their high parts fit 32 bits, and
//!   returns reduced limbs. Not sourced. A debug assertion and the tests check it.
//! - `weak_reduce` needs lanes below `2^32` and returns reduced limbs: 28 bits and a carry of
//!   4 bits. Source: `gf_weak_reduce` of libdecaf, `arch_32/f_impl.h`, lines 31 to 39.
//! - `add_nr` needs sums below `2^32` and returns them unreduced. Source: `gf_add_RAW`,
//!   `arch_32/f_impl.h`, lines 12 to 16.
//! - `sub_nr` needs a subtrahend with limbs of at most `2^29 - 4`, the smallest limb of `2p`,
//!   and returns reduced limbs. A reduced element and a product are both within it. Source:
//!   `gf_sub_nr`, `src/include/field.h`, lines 42 to 46, biases by `2p` and reduces for a
//!   headroom of 2. The bound on the subtrahend is not sourced. A debug assertion and the
//!   tests check it.
//! - `mul` and `sqr` need limbs below `HEADROOM` times `REDUCED`. They return limbs below
//!   `2^28`, and limbs 1 and 9 below `2^29`. Sources: `GF_HEADROOM` is 2 in
//!   `arch_32/f_impl.h`, line 5. Nath and Sarkar, section 6, remark 3, state that two more
//!   bits in every limb overflow the multiplication. Their appendix A gives the output, "one
//!   bit extra in the second and ninth limb". Debug assertions check the operands, and the
//!   tests run the largest ones.
//! - `sqr_second_pair` needs the same limbs as `sqr`. It computes the columns of `sqr` in
//!   lanes 2 and 3, from the same limbs and the same sums of a low and a high limb, below
//!   `2 * (2^29 + 2^5) = 2^30 + 2^6`, and so returns the same limbs there.
//! - The second Karatsuba step multiplies sums of four limbs. A sum must fit the 32 bits
//!   `vpmuludq` reads. Not sourced. Four limbs within the bound above add up to less than
//!   `2^31 + 2^7`, and the tests compare with `arch_32` at that bound.
//! - `ladder_step` needs limbs of at most `2^29 - 4` in its state, as the subtrahend of
//!   `sub_nr`, since each Hadamard transform subtracts lanes of its input. It returns a
//!   product. A transform adds two such limbs, or one and `2p`, below `2^30`, and reduces.
//!   The constant multiplies a reduced limb and adds a product: below
//!   `2^29 + 2^16 * (2^28 + 2^4) < 2^45`, so that a carry is at most `2^17`, and the chain
//!   leaves limbs of at most `2^28`. Every operand of a multiplication is therefore reduced, a
//!   product, or the base. Not sourced. Debug assertions and the tests check it.
//!
//! The tests compare every limb of every lane with `arch_32`, and every value with the scalar
//! backend of the build. One test sets every limb of both operands to the bound. That it
//! covers the largest column is not sourced: it holds if a column, a sum of limb products
//! once the Karatsuba terms cancel, grows with every limb.

#[cfg(test)]
mod tests;

#[cfg(test)]
use core::arch::x86_64::_mm256_sub_epi32;
use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_add_epi64, _mm256_and_si256, _mm256_blend_epi32,
    _mm256_extract_epi64, _mm256_max_epu32, _mm256_mul_epu32, _mm256_permute4x64_epi64,
    _mm256_set_epi64x, _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_shuffle_epi32,
    _mm256_srli_epi64, _mm256_sub_epi64, _mm256_testz_si256, _mm256_xor_si256,
};

use subtle::{Choice, ConditionallySelectable};

use super::FieldElement;

cpufeatures::new!(cpuid_avx2, "avx2");

/// The low 28 bits of a limb.
const MASK: u32 = (1 << 28) - 1;

/// The bound on a limb after a weak reduction, `2^28 + 2^4`.
const REDUCED: u32 = (1 << 28) + (1 << 4);

/// Unreduced additions an operand of [`mul`] tolerates, `GF_HEADROOM` of libdecaf's `arch_32`.
const HEADROOM: u32 = 2;

/// The constant `(A + 2) / 4` of the ladder step of Nath and Sarkar, for `A = 156326`.
const A24: u32 = (156_326 + 2) / 4;

/// A limb of four elements, each in the low 32 bits of a lane of 64 bits.
type Lanes = __m256i;

/// The low eight and the high eight limbs of 28 bits of four elements, each in little-endian
/// order.
type Limbs = [[Lanes; 8]; 2];

/// The limbs of 28 bits of a single element, in little-endian order.
type Limbs28 = [u32; 16];

/// Evidence of AVX2 on the running processor.
#[derive(Clone, Copy, Debug)]
pub struct Avx2(());

impl Avx2 {
    /// Returns the evidence if the processor and the operating system support AVX2.
    pub fn detect() -> Option<Self> {
        cpuid_avx2::get().then_some(Self(()))
    }
}

/// Four field elements, element `k` in lane `k` of every limb.
#[derive(Clone, Copy, Debug)]
pub struct FieldElementX4(Limbs);

impl FieldElementX4 {
    /// Returns the four elements side by side, with reduced limbs.
    ///
    /// Every limb of 56 bits of an element must be below `2^60`.
    pub fn new(elements: &[FieldElement; 4], avx2: Avx2) -> Self {
        Self::from_limbs(&elements.each_ref().map(limbs28), avx2).weak_reduce()
    }

    /// Returns the elements with the given limbs of 28 bits.
    fn from_limbs(limbs: &[Limbs28; 4], _: Avx2) -> Self {
        // SAFETY: `load` needs AVX2 and nothing else. `Avx2::detect` alone builds an `Avx2`,
        // and only after it found AVX2 in the processor and the operating system.
        Self(unsafe { load(limbs) })
    }

    /// Returns the limbs of 28 bits of the four elements.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "a limb is the low 32 bits of its lane"
    )]
    fn limbs(&self) -> [Limbs28; 4] {
        // SAFETY: `store` needs AVX2 and nothing else. A `FieldElementX4` is built only from an
        // `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`, and
        // only after it found AVX2 in the processor and the operating system.
        let lanes = unsafe { store(&self.0) };
        lanes.map(|lane| lane.map(|limb| limb as u32))
    }

    /// Returns the four elements.
    pub fn elements(&self) -> [FieldElement; 4] {
        self.limbs().each_ref().map(element)
    }

    /// Returns `self + b` in every lane, without reducing.
    #[cfg(test)]
    fn add_nr(&self, b: &Self) -> Self {
        // SAFETY: `add_raw` needs AVX2 and nothing else. A `FieldElementX4` is built only from an
        // `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`, and
        // only after it found AVX2 in the processor and the operating system.
        Self(unsafe { add_raw(&self.0, &b.0) })
    }

    /// Returns `self - b` in every lane, with reduced limbs.
    ///
    /// The limbs of `b` must be at most `2^29 - 4`, as those of a product are.
    #[cfg(test)]
    fn sub_nr(&self, b: &Self) -> Self {
        // SAFETY: `sub_nr` needs AVX2 and nothing else. A `FieldElementX4` is built only from an
        // `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`, and
        // only after it found AVX2 in the processor and the operating system.
        Self(unsafe { sub_nr(&self.0, &b.0) })
    }

    /// Returns `self` with the carries of its limbs propagated once.
    pub fn weak_reduce(&self) -> Self {
        // SAFETY: `weak_reduce` needs AVX2 and nothing else. A `FieldElementX4` is built only from an
        // `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`, and
        // only after it found AVX2 in the processor and the operating system.
        Self(unsafe { weak_reduce(&self.0) })
    }

    /// Returns `self * b` in every lane.
    ///
    /// The limbs of both must be below `2^29 + 2^5`, twice the bound on a reduced limb.
    #[cfg(test)]
    fn mul(&self, b: &Self) -> Self {
        // SAFETY: `mul` needs AVX2 and nothing else. A `FieldElementX4` is built only from an
        // `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`, and
        // only after it found AVX2 in the processor and the operating system.
        Self(unsafe { mul(&self.0, &b.0) })
    }

    /// Returns `self * self` in every lane.
    ///
    /// The limbs must be below `2^29 + 2^5`, twice the bound on a reduced limb.
    #[cfg(test)]
    fn sqr(&self) -> Self {
        // SAFETY: `sqr` needs AVX2 and nothing else. A `FieldElementX4` is built only from an
        // `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`, and
        // only after it found AVX2 in the processor and the operating system.
        Self(unsafe { sqr(&self.0) })
    }

    /// Returns `self * self` in lanes 2 and 3. Lanes 0 and 1 hold no value of use.
    ///
    /// The limbs must be below `2^29 + 2^5`, twice the bound on a reduced limb.
    #[cfg(test)]
    fn sqr_second_pair(&self) -> Self {
        // SAFETY: `sqr_second_pair` needs AVX2 and nothing else. A `FieldElementX4` is built only
        // from an `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`,
        // and only after it found AVX2 in the processor and the operating system.
        Self(unsafe { sqr_second_pair(&self.0) })
    }

    /// Returns `self^(2^n)` in every lane, for `n` of at least one.
    ///
    /// The limbs must be below `2^29 + 2^5`, twice the bound on a reduced limb.
    #[cfg(test)]
    fn sqrn(&self, n: u32) -> Self {
        // SAFETY: `sqrn` needs AVX2 and nothing else. A `FieldElementX4` is built only from an
        // `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`, and
        // only after it found AVX2 in the processor and the operating system.
        Self(unsafe { sqrn(&self.0, n) })
    }

    /// Exchanges elements 0 and 1 with elements 2 and 3 if `swap` is set.
    pub fn cond_swap_pairs(&mut self, swap: Choice) {
        let mask = u64::conditional_select(&0, &u64::MAX, swap);
        // SAFETY: `swap_pairs` needs AVX2 and nothing else. A `FieldElementX4` is built only from an
        // `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`, and
        // only after it found AVX2 in the processor and the operating system.
        unsafe { swap_pairs(&mut self.0, mask) };
    }

    /// Returns the next state of the Montgomery ladder, for `X2, Z2, X3, Z3` in lanes 0 to 3.
    ///
    /// `base` holds 0, 0, 1 and `x_1` of RFC 7748 in lanes 0 to 3, as in Algorithm 7 of Nath and
    /// Sarkar. The limbs of `self` must be at most `2^29 - 4`, as those of a product are, and
    /// those of `base` below `2^29 + 2^5`.
    pub fn ladder_step(&self, base: &Self) -> Self {
        // SAFETY: `ladder_step` needs AVX2 and nothing else. A `FieldElementX4` is built only from
        // an `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`, and
        // only after it found AVX2 in the processor and the operating system.
        Self(unsafe { ladder_step(&self.0, &base.0) })
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for FieldElementX4 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

cpubits::cpubits! {
    16 | 32 => {
        /// Returns the limbs of 28 bits of `element`.
        fn limbs28(element: &FieldElement) -> Limbs28 {
            element.0
        }

        /// Returns the element with the given limbs of 28 bits.
        fn element(limbs: &Limbs28) -> FieldElement {
            FieldElement(*limbs)
        }
    }
    64 => {
        /// Returns the limbs of 28 bits of `element`. Its limbs of 56 bits must be below `2^60`.
        #[allow(
            clippy::cast_possible_truncation,
            reason = "the mask keeps 28 bits, and the bound on the limb leaves 32 bits above them"
        )]
        fn limbs28(element: &FieldElement) -> Limbs28 {
            debug_assert!(element.0.iter().all(|limb| limb >> 60 == 0));
            let mut limbs = [0; 16];
            for (i, limb) in element.0.into_iter().enumerate() {
                limbs[2 * i] = (limb as u32) & MASK;
                limbs[2 * i + 1] = (limb >> 28) as u32;
            }
            limbs
        }

        /// Returns the element with the given limbs of 28 bits.
        fn element(limbs: &Limbs28) -> FieldElement {
            let mut element = FieldElement::ZERO;
            for (i, limb) in element.0.iter_mut().enumerate() {
                *limb = u64::from(limbs[2 * i]) + (u64::from(limbs[2 * i + 1]) << 28);
            }
            element
        }
    }
}

#[target_feature(enable = "avx2")]
fn splat(x: u32) -> Lanes {
    _mm256_set1_epi64x(i64::from(x))
}

#[target_feature(enable = "avx2")]
fn load(limbs: &[Limbs28; 4]) -> Limbs {
    let [a, b, c, d] = limbs;
    let mut out = [[_mm256_setzero_si256(); 8]; 2];
    for i in 0..16 {
        out[i / 8][i % 8] = _mm256_set_epi64x(d[i].into(), c[i].into(), b[i].into(), a[i].into());
    }
    out
}

#[target_feature(enable = "avx2")]
fn store(a: &Limbs) -> [[u64; 16]; 4] {
    // LLVM reads a lane of 32 bits out with `vextractps`, and BINSEC rejects that instruction.
    let mut out = [[0; 16]; 4];
    for i in 0..16 {
        let limb = a[i / 8][i % 8];
        out[0][i] = _mm256_extract_epi64::<0>(limb).cast_unsigned();
        out[1][i] = _mm256_extract_epi64::<1>(limb).cast_unsigned();
        out[2][i] = _mm256_extract_epi64::<2>(limb).cast_unsigned();
        out[3][i] = _mm256_extract_epi64::<3>(limb).cast_unsigned();
    }
    out
}

/// Returns whether every lane is below `bound`.
#[target_feature(enable = "avx2")]
fn is_below(a: &Limbs, bound: u32) -> bool {
    let max = splat(bound - 1);
    let mut worst = max;
    for limb in a.iter().flatten() {
        worst = _mm256_max_epu32(worst, *limb);
    }
    let over = _mm256_xor_si256(worst, max);
    _mm256_testz_si256(over, over) == 1
}

/// Returns `a + b` without carrying.
#[cfg(test)]
#[target_feature(enable = "avx2")]
#[inline]
fn add_raw(a: &Limbs, b: &Limbs) -> Limbs {
    let mut c = *a;
    for i in 0..16 {
        c[i / 8][i % 8] = _mm256_add_epi32(a[i / 8][i % 8], b[i / 8][i % 8]);
    }
    c
}

/// Returns `a - b + 2p` with reduced limbs, for limbs of `b` of at most `2^29 - 4`.
#[cfg(test)]
#[target_feature(enable = "avx2")]
#[inline]
fn sub_nr(a: &Limbs, b: &Limbs) -> Limbs {
    let co1 = 2 * MASK;
    let co2 = co1 - 2;
    debug_assert!(is_below(b, co2 + 1));
    let mut c = *a;
    for i in 0..16 {
        let bias = splat(if i == 8 { co2 } else { co1 });
        let difference = _mm256_sub_epi32(a[i / 8][i % 8], b[i / 8][i % 8]);
        c[i / 8][i % 8] = _mm256_add_epi32(difference, bias);
    }
    weak_reduce(&c)
}

/// Returns `a` with every limb below [`REDUCED`].
#[target_feature(enable = "avx2")]
#[inline]
fn weak_reduce(a: &Limbs) -> Limbs {
    let mask = splat(MASK);
    let tmp = _mm256_srli_epi64::<28>(a[1][7]);
    let mut a = *a;
    a[1][0] = _mm256_add_epi32(a[1][0], tmp);
    let mut c = a;
    for i in 1..16 {
        let carry = _mm256_srli_epi64::<28>(a[(i - 1) / 8][(i - 1) % 8]);
        c[i / 8][i % 8] = _mm256_add_epi32(_mm256_and_si256(a[i / 8][i % 8], mask), carry);
    }
    c[0][0] = _mm256_add_epi32(_mm256_and_si256(a[0][0], mask), tmp);
    c
}

/// Returns the sums of the low and the high limbs.
#[target_feature(enable = "avx2")]
#[inline]
fn fold(a: &Limbs) -> [Lanes; 8] {
    let [mut sum, high] = *a;
    for i in 0..8 {
        sum[i] = _mm256_add_epi32(sum[i], high[i]);
    }
    sum
}

/// Returns the seven columns of `x * y`, modulo `2^64`.
#[target_feature(enable = "avx2")]
#[inline]
fn mul4(x: &[Lanes; 4], y: &[Lanes; 4]) -> [Lanes; 7] {
    let mut columns = [_mm256_setzero_si256(); 7];
    for i in 0..4 {
        for k in 0..4 {
            let product = _mm256_mul_epu32(x[i], y[k]);
            columns[i + k] = _mm256_add_epi64(columns[i + k], product);
        }
    }
    columns
}

/// Returns the fifteen columns of `x * y` and a zero, modulo `2^64`, by a Karatsuba step on
/// four limbs. The limbs must be below `2^31`, so that the sum of two fits 32 bits.
#[target_feature(enable = "avx2")]
#[inline]
fn mul8(x: &[Lanes; 8], y: &[Lanes; 8]) -> [Lanes; 16] {
    let [x0, x1, x2, x3, x4, x5, x6, x7] = *x;
    let [y0, y1, y2, y3, y4, y5, y6, y7] = *y;
    let (x_low, x_high) = ([x0, x1, x2, x3], [x4, x5, x6, x7]);
    let (y_low, y_high) = ([y0, y1, y2, y3], [y4, y5, y6, y7]);
    let (mut x_sum, mut y_sum) = (x_low, y_low);
    for i in 0..4 {
        x_sum[i] = _mm256_add_epi32(x_low[i], x_high[i]);
        y_sum[i] = _mm256_add_epi32(y_low[i], y_high[i]);
    }
    let low = mul4(&x_low, &y_low);
    let high = mul4(&x_high, &y_high);
    let sum = mul4(&x_sum, &y_sum);

    // A middle term may wrap below zero, and the column it enters brings it back.
    let mut columns = [_mm256_setzero_si256(); 16];
    for k in 0..7 {
        let middle = _mm256_sub_epi64(_mm256_sub_epi64(sum[k], low[k]), high[k]);
        columns[k] = _mm256_add_epi64(columns[k], low[k]);
        columns[k + 4] = _mm256_add_epi64(columns[k + 4], middle);
        columns[k + 8] = _mm256_add_epi64(columns[k + 8], high[k]);
    }
    columns
}

/// Returns `x[lo + hi - i] * x[i]` summed for `i` from `lo` to `hi`, modulo `2^64`, with each
/// product of two distinct limbs computed once.
#[target_feature(enable = "avx2")]
#[inline]
fn dot_sqr(x: &[Lanes; 8], lo: usize, hi: usize) -> Lanes {
    let mut cross = _mm256_setzero_si256();
    let (mut i, mut k) = (lo, hi);
    while i < k {
        cross = _mm256_add_epi64(cross, _mm256_mul_epu32(x[i], x[k]));
        i += 1;
        k -= 1;
    }
    let mut sum = _mm256_add_epi64(cross, cross);
    if i == k {
        sum = _mm256_add_epi64(sum, _mm256_mul_epu32(x[i], x[i]));
    }
    sum
}

/// The sums of the limb products of a column, for the low limbs, the high limbs and the sums
/// of the two. The first entry holds the products whose indices add up to the column `j`, the
/// second those whose indices add up to `j + 8`.
type Column = [[Lanes; 3]; 2];

/// Returns column `J` of `a * a`, from the limbs and their fold. `J` is a constant, so that
/// the loops have constant bounds.
#[cfg(test)]
#[target_feature(enable = "avx2")]
#[inline]
fn column_sqr<const J: usize>(a: &Limbs, aa: &[Lanes; 8]) -> Column {
    [
        [
            dot_sqr(&a[0], 0, J),
            dot_sqr(&a[1], 0, J),
            dot_sqr(aa, 0, J),
        ],
        [
            dot_sqr(&a[0], J + 1, 7),
            dot_sqr(&a[1], J + 1, 7),
            dot_sqr(aa, J + 1, 7),
        ],
    ]
}

/// Returns column `J` of `a * a` in lanes 2 and 3, from `halves` of [`sqr_second_pair`] and
/// the first eight columns of the square of its `sums`.
#[target_feature(enable = "avx2")]
#[inline]
fn column_sqr_second_pair<const J: usize>(halves: &[Lanes; 8], sum_columns: &[Lanes; 8]) -> Column {
    let low = dot_sqr(halves, 0, J);
    let high = dot_sqr(halves, J + 1, 7);
    // The mask 68 copies lanes 0 and 1 to lanes 2 and 3. Column `J + 8` of the sums lies in
    // lanes 0 and 1 of column `6 - J`, and there is no column 15.
    let upper = if J < 7 {
        sum_columns[6 - J]
    } else {
        _mm256_setzero_si256()
    };
    [
        [low, _mm256_permute4x64_epi64::<68>(low), sum_columns[J]],
        [
            high,
            _mm256_permute4x64_epi64::<68>(high),
            _mm256_permute4x64_epi64::<68>(upper),
        ],
    ]
}

/// Returns the limbs of a product from its columns.
#[target_feature(enable = "avx2")]
#[inline]
fn carry_columns(columns: &[Column; 8]) -> Limbs {
    let mask = splat(MASK);
    let mut c = [[_mm256_setzero_si256(); 8]; 2];
    let (mut accum0, mut accum1) = (_mm256_setzero_si256(), _mm256_setzero_si256());

    // An intermediate value of an accumulator may be negative, so they wrap.
    for j in 0..8 {
        let [low, high, sum] = columns[j][0];
        accum1 = _mm256_sub_epi64(_mm256_add_epi64(accum1, sum), low);
        accum0 = _mm256_add_epi64(_mm256_add_epi64(accum0, high), low);

        let [low, high, sum] = columns[j][1];
        accum0 = _mm256_add_epi64(_mm256_sub_epi64(accum0, low), sum);
        accum1 = _mm256_add_epi64(_mm256_add_epi64(accum1, high), sum);

        c[0][j] = _mm256_and_si256(accum0, mask);
        c[1][j] = _mm256_and_si256(accum1, mask);

        accum0 = _mm256_srli_epi64::<28>(accum0);
        accum1 = _mm256_srli_epi64::<28>(accum1);
    }

    accum0 = _mm256_add_epi64(accum0, accum1);
    accum0 = _mm256_add_epi64(accum0, c[1][0]);
    accum1 = _mm256_add_epi64(accum1, c[0][0]);
    c[1][0] = _mm256_and_si256(accum0, mask);
    c[0][0] = _mm256_and_si256(accum1, mask);

    c[1][1] = _mm256_add_epi64(c[1][1], _mm256_srli_epi64::<28>(accum0));
    c[0][1] = _mm256_add_epi64(c[0][1], _mm256_srli_epi64::<28>(accum1));
    c
}

/// Returns `a * b`, for limbs below [`HEADROOM`] times [`REDUCED`].
#[target_feature(enable = "avx2")]
fn mul(a: &Limbs, b: &Limbs) -> Limbs {
    debug_assert!(is_below(a, HEADROOM * REDUCED) && is_below(b, HEADROOM * REDUCED));
    let low = mul8(&a[0], &b[0]);
    let high = mul8(&a[1], &b[1]);
    let sum = mul8(&fold(a), &fold(b));
    let mut columns = [[[_mm256_setzero_si256(); 3]; 2]; 8];
    for j in 0..8 {
        columns[j] = [
            [low[j], high[j], sum[j]],
            [low[j + 8], high[j + 8], sum[j + 8]],
        ];
    }
    carry_columns(&columns)
}

/// Returns `a * a`, for limbs below [`HEADROOM`] times [`REDUCED`].
#[cfg(test)]
#[target_feature(enable = "avx2")]
fn sqr(a: &Limbs) -> Limbs {
    debug_assert!(is_below(a, HEADROOM * REDUCED));
    let aa = fold(a);
    carry_columns(&[
        column_sqr::<0>(a, &aa),
        column_sqr::<1>(a, &aa),
        column_sqr::<2>(a, &aa),
        column_sqr::<3>(a, &aa),
        column_sqr::<4>(a, &aa),
        column_sqr::<5>(a, &aa),
        column_sqr::<6>(a, &aa),
        column_sqr::<7>(a, &aa),
    ])
}

/// Returns `a * a` in lanes 2 and 3, for limbs below [`HEADROOM`] times [`REDUCED`], by the
/// arrangement of Nath and Sarkar, section 6. Lanes 0 and 1 hold no value of use.
#[target_feature(enable = "avx2")]
fn sqr_second_pair(a: &Limbs) -> Limbs {
    debug_assert!(is_below(a, HEADROOM * REDUCED));
    let aa = fold(a);
    let (mut halves, mut sums) = (aa, aa);
    for i in 0..8 {
        // The mask 238 copies lanes 2 and 3 to lanes 0 and 1, and the blend takes lanes 2 and 3
        // of its second operand. The sums enter lanes 0 and 1 in reverse order.
        let high = _mm256_permute4x64_epi64::<238>(a[1][i]);
        halves[i] = _mm256_blend_epi32::<0xf0>(high, a[0][i]);
        let reversed = _mm256_permute4x64_epi64::<238>(aa[7 - i]);
        sums[i] = _mm256_blend_epi32::<0xf0>(reversed, aa[i]);
    }
    let sum_columns = [
        dot_sqr(&sums, 0, 0),
        dot_sqr(&sums, 0, 1),
        dot_sqr(&sums, 0, 2),
        dot_sqr(&sums, 0, 3),
        dot_sqr(&sums, 0, 4),
        dot_sqr(&sums, 0, 5),
        dot_sqr(&sums, 0, 6),
        dot_sqr(&sums, 0, 7),
    ];
    carry_columns(&[
        column_sqr_second_pair::<0>(&halves, &sum_columns),
        column_sqr_second_pair::<1>(&halves, &sum_columns),
        column_sqr_second_pair::<2>(&halves, &sum_columns),
        column_sqr_second_pair::<3>(&halves, &sum_columns),
        column_sqr_second_pair::<4>(&halves, &sum_columns),
        column_sqr_second_pair::<5>(&halves, &sum_columns),
        column_sqr_second_pair::<6>(&halves, &sum_columns),
        column_sqr_second_pair::<7>(&halves, &sum_columns),
    ])
}

/// Returns `a^(2^n)`, for `n` of at least one and limbs below [`HEADROOM`] times [`REDUCED`].
#[cfg(test)]
#[target_feature(enable = "avx2")]
fn sqrn(a: &Limbs, n: u32) -> Limbs {
    debug_assert!(n > 0);
    // Two buffers take the results in turn. A squaring into its own operand would go through a
    // third one and a copy.
    let mut y = sqr(a);
    for _ in 0..(n - 1) / 2 {
        let t = sqr(&y);
        y = sqr(&t);
    }
    if n.is_multiple_of(2) { sqr(&y) } else { y }
}

/// Exchanges lanes 0 and 1 with lanes 2 and 3 where the bits of `mask` are set.
#[target_feature(enable = "avx2")]
fn swap_pairs(a: &mut Limbs, mask: u64) {
    let mask = _mm256_set1_epi64x(mask.cast_signed());
    for i in 0..16 {
        let limb = a[i / 8][i % 8];
        let other = _mm256_permute4x64_epi64::<0x4e>(limb);
        let both = _mm256_and_si256(_mm256_xor_si256(limb, other), mask);
        a[i / 8][i % 8] = _mm256_xor_si256(limb, both);
    }
}

/// Returns `x + y` in each lane of a pair, or `x - y + 2p` where `negate` holds `2^32 - 1`,
/// without reducing, and the same with lanes 0 and 1 copied to lanes 2 and 3. `x` is the first
/// lane of the pair masked by `keep`, and `y` the second.
#[target_feature(enable = "avx2")]
#[inline]
fn hadamard(a: &Limbs, keep: Lanes, negate: Lanes) -> [Limbs; 2] {
    let co1 = 2 * MASK;
    let co2 = co1 - 2;
    debug_assert!(is_below(a, co2 + 1));
    let bias = [co1, co2].map(|co| _mm256_and_si256(splat(co + 1), negate));
    let mut c = [[[_mm256_setzero_si256(); 8]; 2]; 2];
    for (k, half) in a.iter().enumerate() {
        for (j, limb) in half.iter().enumerate() {
            // Algorithms 5 and 6 of Nath and Sarkar: `(2^32 - 1 - y) + (2p + 1)` is `2p - y`
            // modulo `2^32`. The masks 68 and 238 copy the first and the second lane of a pair.
            let x = _mm256_and_si256(_mm256_shuffle_epi32::<68>(*limb), keep);
            let y = _mm256_xor_si256(_mm256_shuffle_epi32::<238>(*limb), negate);
            let bias = bias[usize::from(k == 1 && j == 0)];
            c[0][k][j] = _mm256_add_epi32(x, _mm256_add_epi32(y, bias));
            c[1][k][j] = _mm256_permute4x64_epi64::<68>(c[0][k][j]);
        }
    }
    c
}

/// Returns lanes 0 and 1 of `b` and lanes 2 and 3 of `d`.
#[target_feature(enable = "avx2")]
fn blend_pairs(b: &Limbs, d: &Limbs) -> Limbs {
    let mut c = *b;
    for i in 0..16 {
        c[i / 8][i % 8] = _mm256_blend_epi32::<0xf0>(b[i / 8][i % 8], d[i / 8][i % 8]);
    }
    c
}

/// Returns `a * w + b` in lanes 0 and 1 and `a * w + d` in lanes 2 and 3, with limbs of at
/// most `2^28`, for lanes of `w` below `2^16`, reduced limbs of `a` and limbs of `b` and `d` of
/// at most `2^29 - 4`.
#[target_feature(enable = "avx2")]
#[inline]
fn mulw_add(a: &Limbs, w: Lanes, b: &Limbs, d: &Limbs) -> Limbs {
    debug_assert!(is_below(a, REDUCED) && is_below(&blend_pairs(b, d), 2 * MASK - 1));
    let mask = splat(MASK);
    let mut c = [[_mm256_setzero_si256(); 8]; 2];
    let (mut accum0, mut accum8) = (_mm256_setzero_si256(), _mm256_setzero_si256());
    for i in 0..8 {
        let low = _mm256_blend_epi32::<0xf0>(b[0][i], d[0][i]);
        let high = _mm256_blend_epi32::<0xf0>(b[1][i], d[1][i]);
        accum0 = _mm256_add_epi64(accum0, _mm256_add_epi64(_mm256_mul_epu32(w, a[0][i]), low));
        accum8 = _mm256_add_epi64(accum8, _mm256_add_epi64(_mm256_mul_epu32(w, a[1][i]), high));
        c[0][i] = _mm256_and_si256(accum0, mask);
        accum0 = _mm256_srli_epi64::<28>(accum0);
        c[1][i] = _mm256_and_si256(accum8, mask);
        accum8 = _mm256_srli_epi64::<28>(accum8);
    }

    accum0 = _mm256_add_epi64(accum0, _mm256_add_epi64(accum8, c[1][0]));
    c[1][0] = _mm256_and_si256(accum0, mask);
    c[1][1] = _mm256_add_epi64(c[1][1], _mm256_srli_epi64::<28>(accum0));

    accum8 = _mm256_add_epi64(accum8, c[0][0]);
    c[0][0] = _mm256_and_si256(accum8, mask);
    c[0][1] = _mm256_add_epi64(c[0][1], _mm256_srli_epi64::<28>(accum8));
    debug_assert!(is_below(&c, (1 << 28) + 1));
    c
}

/// Returns the state after a step of the ladder, by Algorithm 8 of Nath and Sarkar.
#[target_feature(enable = "avx2")]
fn ladder_step(a: &Limbs, base: &Limbs) -> Limbs {
    debug_assert!(store(base).iter().take(2).flatten().all(|limb| *limb == 0));
    // BINSEC rejects `vblendps` and `vpermpd`. LLVM emits them for a lane move unless an integer
    // addition in the same loop takes or makes its value. So the copy of step 4 follows the addition
    // of step 2, the blend of step 15 sits in the addition of step 13, and step 9 is an addition.
    let low = i64::from(u32::MAX);
    // A, B, D, C of RFC 7748, section 5, and A, B, A, B: steps 2 to 5.
    let [sums, copies] = hadamard(a, _mm256_set1_epi64x(-1), _mm256_set_epi64x(0, low, low, 0));
    let abdc = weak_reduce(&sums);
    let abab = weak_reduce(&copies);
    // AA, BB, DA, CB, and BB, E, DA + CB, DA - CB: steps 6 to 8.
    let products = mul(&abdc, &abab);
    let keep = _mm256_set_epi64x(-1, -1, -1, 0);
    let negate = _mm256_set_epi64x(low, 0, low, 0);
    let [sums, _] = hadamard(&products, keep, negate);
    let h = weak_reduce(&sums);
    // BB, E, 1, x_1: steps 9 to 11.
    let keep = _mm256_set_epi64x(0, 0, -1, -1);
    let mut factors = [[_mm256_setzero_si256(); 8]; 2];
    for (k, half) in h.iter().enumerate() {
        for (j, limb) in half.iter().enumerate() {
            factors[k][j] = _mm256_add_epi32(_mm256_and_si256(*limb, keep), base[k][j]);
        }
    }
    // AA, BB + a24 * E, (DA + CB)^2, (DA - CB)^2: steps 12 to 15.
    let squares = sqr_second_pair(&h);
    let w = _mm256_set_epi64x(0, 0, A24.into(), 0);
    let left = mulw_add(&h, w, &products, &squares);
    mul(&left, &factors)
}
