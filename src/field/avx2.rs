//! Four field elements side by side in AVX2 registers, the vector backend of the X448 ladder.
//!
//! An element has sixteen limbs of 28 bits, as in `arch_32`. Limb `i` of four elements fills one
//! register, element `k` in the low 32 bits of lane `k`. This is the representation of Nath and
//! Sarkar, "Efficient 4-way vectorizations of the Montgomery ladder" (ePrint 2020/378), section
//! 4, and the ladder step is their Algorithm 8. Each lane runs the multiplication of libdecaf
//! (`src/p448/arch_32/f_impl.c`, Copyright (c) 2014-2016 Cryptography Research, Inc., MIT
//! License). No code is taken from hp-ecc-vec, whose Curve448 files carry an LGPL-3.0-or-later
//! header.

#[cfg(test)]
mod tests;

use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_add_epi64, _mm256_and_si256, _mm256_blend_epi32,
    _mm256_extract_epi64, _mm256_max_epu32, _mm256_mul_epu32, _mm256_permute4x64_epi64,
    _mm256_set_epi64x, _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_shuffle_epi32,
    _mm256_srli_epi64, _mm256_sub_epi64, _mm256_testz_si256, _mm256_xor_si256,
};

use subtle::{Choice, ConditionallySelectable};

use super::FieldElement;
use crate::point::decaf_bzero;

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
        let mut lanes = unsafe { store(&self.0) };
        let limbs = lanes.map(|lane| lane.map(|limb| limb as u32));
        decaf_bzero!(lanes);
        limbs
    }

    /// Returns the four elements.
    pub fn elements(&self) -> [FieldElement; 4] {
        let mut limbs = self.limbs();
        let elements = limbs.each_ref().map(element);
        decaf_bzero!(limbs);
        elements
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
        let mut product = *self;
        // SAFETY: `mul` needs AVX2 and nothing else. A `FieldElementX4` is built only from an
        // `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`, and
        // only after it found AVX2 in the processor and the operating system.
        unsafe { mul(&mut product.0, &self.0, &b.0) };
        product
    }

    /// Returns `self * self` in lanes 2 and 3. Lanes 0 and 1 hold no value of use.
    ///
    /// The limbs must be below `2^29 + 2^5`, twice the bound on a reduced limb.
    #[cfg(test)]
    fn sqr_second_pair(&self) -> Self {
        let mut square = *self;
        // SAFETY: `sqr_second_pair` needs AVX2 and nothing else. A `FieldElementX4` is built only
        // from an `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`,
        // and only after it found AVX2 in the processor and the operating system.
        unsafe { sqr_second_pair(&mut square.0, &self.0) };
        square
    }

    /// Exchanges elements 0 and 1 with elements 2 and 3 if `swap` is set.
    pub fn cond_swap_pairs(&mut self, swap: Choice) {
        let mask = u64::conditional_select(&0, &u64::MAX, swap);
        // SAFETY: `swap_pairs` needs AVX2 and nothing else. A `FieldElementX4` is built only from an
        // `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`, and
        // only after it found AVX2 in the processor and the operating system.
        unsafe { swap_pairs(&mut self.0, mask) };
    }

    /// Advances the Montgomery ladder by a step, for `X2, Z2, X3, Z3` in lanes 0 to 3.
    ///
    /// `base` holds 0, 0, 1 and `x_1` of RFC 7748 in lanes 0 to 3, as in Algorithm 7 of Nath and
    /// Sarkar. The limbs of `self` must be at most `2^29 - 4`, as those of a product are, and
    /// those of `base` below `2^29 + 2^5`. The intermediate values stay in `scratch`.
    pub fn ladder_step(&mut self, base: &Self, scratch: &mut LadderScratch) {
        // SAFETY: `ladder_step` needs AVX2 and nothing else. A `FieldElementX4` is built only from
        // an `Avx2` or from another `FieldElementX4`. `Avx2::detect` alone builds an `Avx2`, and
        // only after it found AVX2 in the processor and the operating system.
        unsafe { ladder_step(&mut self.0, &base.0, scratch) };
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for FieldElementX4 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// The intermediate values of a ladder step, kept outside the step for its caller to clear.
#[derive(Clone, Copy, Debug)]
pub struct LadderScratch {
    abdc: Limbs,
    abab: Limbs,
    products: Limbs,
    h: Limbs,
    factors: Limbs,
    squares: Limbs,
    left: Limbs,
}

impl LadderScratch {
    /// Returns intermediate values of zero.
    pub fn new(avx2: Avx2) -> Self {
        let zero = FieldElementX4::from_limbs(&[[0; 16]; 4], avx2).0;
        Self {
            abdc: zero,
            abab: zero,
            products: zero,
            h: zero,
            factors: zero,
            squares: zero,
            left: zero,
        }
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for LadderScratch {
    fn zeroize(&mut self) {
        let Self {
            abdc,
            abab,
            products,
            h,
            factors,
            squares,
            left,
        } = self;
        for value in [abdc, abab, products, h, factors, squares, left] {
            value.zeroize();
        }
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

/// Sets `c` to the limbs of a product from its columns.
#[target_feature(enable = "avx2")]
#[inline]
fn carry_columns(c: &mut Limbs, columns: &[Column; 8]) {
    let mask = splat(MASK);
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
}

/// Sets `c` to `a * b` with limbs below `2^28`, and limbs 1 and 9 below `2^29`, for limbs below
/// [`HEADROOM`] times [`REDUCED`].
#[target_feature(enable = "avx2")]
fn mul(c: &mut Limbs, a: &Limbs, b: &Limbs) {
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
    carry_columns(c, &columns);
}

/// Sets `c` to `a * a` in lanes 2 and 3, for limbs below [`HEADROOM`] times [`REDUCED`], by the
/// arrangement of Nath and Sarkar, section 6. Lanes 0 and 1 hold no value of use.
#[target_feature(enable = "avx2")]
fn sqr_second_pair(c: &mut Limbs, a: &Limbs) {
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
    let columns = [
        column_sqr_second_pair::<0>(&halves, &sum_columns),
        column_sqr_second_pair::<1>(&halves, &sum_columns),
        column_sqr_second_pair::<2>(&halves, &sum_columns),
        column_sqr_second_pair::<3>(&halves, &sum_columns),
        column_sqr_second_pair::<4>(&halves, &sum_columns),
        column_sqr_second_pair::<5>(&halves, &sum_columns),
        column_sqr_second_pair::<6>(&halves, &sum_columns),
        column_sqr_second_pair::<7>(&halves, &sum_columns),
    ];
    carry_columns(c, &columns);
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
/// lane of the pair masked by `keep`, and `y` the second. The limbs of `a` must be at most
/// `2^29 - 4`, the smallest limb of `2p`.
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

/// Sets `c` to `a * w + b` in lanes 0 and 1 and `a * w + d` in lanes 2 and 3, with limbs of at
/// most `2^28`, for lanes of `w` below `2^16`, reduced limbs of `a` and limbs of `b` and `d` of
/// at most `2^29 - 4`.
#[target_feature(enable = "avx2")]
#[inline]
fn mulw_add(c: &mut Limbs, a: &Limbs, w: Lanes, b: &Limbs, d: &Limbs) {
    debug_assert!(is_below(a, REDUCED) && is_below(&blend_pairs(b, d), 2 * MASK - 1));
    let mask = splat(MASK);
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
    debug_assert!(is_below(c, (1 << 28) + 1));
}

/// Sets `a` to the state after a step of the ladder, by Algorithm 8 of Nath and Sarkar.
#[target_feature(enable = "avx2")]
fn ladder_step(a: &mut Limbs, base: &Limbs, scratch: &mut LadderScratch) {
    debug_assert!(store(base).iter().take(2).flatten().all(|limb| *limb == 0));
    let LadderScratch {
        abdc,
        abab,
        products,
        h,
        factors,
        squares,
        left,
    } = scratch;
    // BINSEC rejects `vblendps` and `vpermpd`. LLVM emits them for a lane move unless an integer
    // addition in the same loop takes or makes its value. So the copy of step 4 follows the addition
    // of step 2, the blend of step 15 sits in the addition of step 13, and step 9 is an addition.
    let low = i64::from(u32::MAX);
    // A, B, D, C of RFC 7748, section 5, and A, B, A, B: steps 2 to 5. The sums before their
    // reduction stay out of `scratch`, where storing them slows X448 by 3% or more.
    let [sums, copies] = hadamard(a, _mm256_set1_epi64x(-1), _mm256_set_epi64x(0, low, low, 0));
    *abdc = weak_reduce(&sums);
    *abab = weak_reduce(&copies);
    // AA, BB, DA, CB, and BB, E, DA + CB, DA - CB: steps 6 to 8.
    mul(products, abdc, abab);
    let keep = _mm256_set_epi64x(-1, -1, -1, 0);
    let negate = _mm256_set_epi64x(low, 0, low, 0);
    let [sums, _] = hadamard(products, keep, negate);
    *h = weak_reduce(&sums);
    // BB, E, 1, x_1: steps 9 to 11.
    let keep = _mm256_set_epi64x(0, 0, -1, -1);
    for (k, half) in h.iter().enumerate() {
        for (j, limb) in half.iter().enumerate() {
            factors[k][j] = _mm256_add_epi32(_mm256_and_si256(*limb, keep), base[k][j]);
        }
    }
    // AA, BB + a24 * E, (DA + CB)^2, (DA - CB)^2: steps 12 to 15.
    sqr_second_pair(squares, h);
    let w = _mm256_set_epi64x(0, 0, A24.into(), 0);
    mulw_add(left, h, w, products, squares);
    mul(a, left, factors);
}
