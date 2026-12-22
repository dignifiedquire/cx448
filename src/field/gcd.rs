//! Inversion in the field by a constant-time extended binary GCD.
//!
//! The algorithm is the one of Pornin, "Optimized binary GCD for modular inversion" (2020), in
//! the form that Mahboubi, Melquiond, Strub and Vallejos Parada proved correct ("Functional
//! correctness of an optimized modular inversion algorithm", ITP 2026, Listing 2), with
//! `k = 32`. The steps on words follow crrl (`src/backend/w64/gf448.rs`). crrl runs 27 outer
//! iterations and 57 more steps on the low words. This module runs the 29 outer iterations of
//! the proof.

#[cfg(test)]
mod tests;

use subtle::Choice;

use super::FieldElement;

/// The inner steps of an outer iteration, `k - 1`.
const INNER: u32 = 31;

/// The outer iterations, `ceil((2 * 448 - 1) / (k - 1))`.
const OUTER: usize = 29;

/// The modulus `p` in words of 64 bits, in little-endian order.
const MODULUS: [u64; 7] = [
    u64::MAX,
    u64::MAX,
    u64::MAX,
    0xffff_fffe_ffff_ffff,
    u64::MAX,
    u64::MAX,
    u64::MAX,
];

/// `2^-899` modulo `p`, which removes the factor of two that each of the `29 * 31` inner steps
/// puts into the coefficients.
const INVERSE_OF_STEPS: FieldElement = FieldElement::literal([
    0,
    0,
    0,
    0,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x00ff_ffff_ffff_ffff,
    0x009f_ffff_ffff_ffff,
]);

/// Returns the word of all ones if the top bit of `x` is set, and zero otherwise.
#[allow(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "the shift copies the sign bit into every bit"
)]
const fn sgnw(x: u64) -> u64 {
    ((x as i64) >> 63) as u64
}

/// Returns the word of all ones if `x` is zero, and zero otherwise.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const fn zero_mask(x: u64) -> u64 {
    ((x | x.wrapping_neg()) >> 63).wrapping_sub(1)
}

/// Returns the word of all ones if `x` is zero, and zero otherwise.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn zero_mask(x: u64) -> u64 {
    // Without the barrier the compiler emits a select, which is a branch on `x` where the
    // target has no conditional move: on 64-bit RISC-V, and on WebAssembly under Wasmer's
    // Singlepass. On x86-64 the barrier costs 3% of an inversion.
    core::hint::black_box((x | x.wrapping_neg()) >> 63).wrapping_sub(1)
}

/// Returns the word of all ones if `xa` is odd and below `xb`, and zero otherwise.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const fn swap_mask(xa: u64, xb: u64) -> u64 {
    let (_, borrow) = sbb(xa, xb, 0);
    (xa & 1).wrapping_neg() & borrow.wrapping_neg()
}

/// Returns the word of all ones if `xa` is odd and below `xb`, and zero otherwise.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const fn swap_mask(xa: u64, xb: u64) -> u64 {
    // The mask of x86-64 and AArch64 becomes a select on WebAssembly, as in `zero_mask`. On
    // x86-64 this form costs 4% of an inversion.
    let (_, borrow) = sbb(xa, xb, 0);
    (xa & borrow).wrapping_neg()
}

/// Returns the leading zeros of `x` without a branch and without an instruction whose time may
/// depend on `x`.
const fn lzcnt(x: u64) -> u64 {
    let m = sgnw((x >> 32).wrapping_sub(1));
    let s = m & 32;
    let x = (x >> 32) ^ (m & (x ^ (x >> 32)));

    let m = sgnw((x >> 16).wrapping_sub(1));
    let s = s | (m & 16);
    let x = (x >> 16) ^ (m & (x ^ (x >> 16)));

    let m = sgnw((x >> 8).wrapping_sub(1));
    let s = s | (m & 8);
    let x = (x >> 8) ^ (m & (x ^ (x >> 8)));

    let m = sgnw((x >> 4).wrapping_sub(1));
    let s = s | (m & 4);
    let x = (x >> 4) ^ (m & (x ^ (x >> 4)));

    let m = sgnw((x >> 2).wrapping_sub(1));
    let s = s | (m & 2);
    let x = (x >> 2) ^ (m & (x ^ (x >> 2)));

    // The two bits left hold 0, 1, 2 or 3, with 2, 1, 0 and 0 leading zeros.
    s.wrapping_add(2u64.wrapping_sub(x) & (x.wrapping_sub(3) >> 2))
}

/// Returns `x - y - borrow` and the borrow out.
const fn sbb(x: u64, y: u64, borrow: u64) -> (u64, u64) {
    let (d, b1) = x.overflowing_sub(y);
    let (d, b2) = d.overflowing_sub(borrow);
    (d, (b1 | b2) as u64)
}

/// Returns the low and the high word of `x1 * y1 + x2 * y2 + z`.
#[allow(clippy::cast_possible_truncation, reason = "the two words are taken apart")]
const fn mul2_add(x1: u64, y1: u64, x2: u64, y2: u64, z: u64) -> (u64, u64) {
    let sum = (x1 as u128 * y1 as u128)
        .wrapping_add(x2 as u128 * y2 as u128)
        .wrapping_add(z as u128);
    (sum as u64, (sum >> 64) as u64)
}

/// Returns approximations of `a` and `b` in one word each: the low 31 bits, and above them the
/// top 33 bits counted from the highest set bit of the two.
fn approximate(a: &[u64; 7], b: &[u64; 7]) -> (u64, u64) {
    let (mut c_hi, mut c_lo) = (u64::MAX, u64::MAX);
    let (mut a_hi, mut a_lo, mut b_hi, mut b_lo) = (0u64, 0u64, 0u64, 0u64);
    for (&aw, &bw) in a.iter().zip(b).rev() {
        a_hi ^= (a_hi ^ aw) & c_hi;
        a_lo ^= (a_lo ^ aw) & c_lo;
        b_hi ^= (b_hi ^ bw) & c_hi;
        b_lo ^= (b_lo ^ bw) & c_lo;
        c_lo = c_hi;
        let mw = aw | bw;
        c_hi &= zero_mask(mw);
    }

    // With `c_lo` clear, two words of each were taken. With `c_lo` set, both values fit in one
    // word. `c_hi` is clear, because `b` is never zero.
    let s = lzcnt(a_hi | b_hi);
    let xa = (a_hi << s) | ((a_lo >> 1) >> (63 - s));
    let xb = (b_hi << s) | ((b_lo >> 1) >> (63 - s));
    let xa = (xa & 0xffff_ffff_8000_0000) | (a[0] & 0x0000_0000_7fff_ffff);
    let xb = (xb & 0xffff_ffff_8000_0000) | (b[0] & 0x0000_0000_7fff_ffff);
    (xa ^ (c_lo & (xa ^ a[0])), xb ^ (c_lo & (xb ^ b[0])))
}

/// Runs the inner steps on the approximations and returns the coefficients `f0, g0, f1, g1`
/// as signed values in two's complement.
fn inner_steps(mut xa: u64, mut xb: u64) -> [u64; 4] {
    // Each word packs `f` in its low half and `g` in its high half.
    let mut fg0 = 1u64;
    let mut fg1 = 1u64 << 32;
    for _ in 0..INNER {
        let a_odd = (xa & 1).wrapping_neg();
        let swap = swap_mask(xa, xb);
        let t1 = swap & (xa ^ xb);
        xa ^= t1;
        xb ^= t1;
        let t2 = swap & (fg0 ^ fg1);
        fg0 ^= t2;
        fg1 ^= t2;
        xa = xa.wrapping_sub(a_odd & xb);
        fg0 = fg0.wrapping_sub(a_odd & fg1);
        xa >>= 1;
        fg1 <<= 1;
    }
    let fg0 = fg0.wrapping_add(0x7fff_ffff_7fff_ffff);
    let fg1 = fg1.wrapping_add(0x7fff_ffff_7fff_ffff);
    [
        (fg0 & 0xffff_ffff).wrapping_sub(0x7fff_ffff),
        (fg0 >> 32).wrapping_sub(0x7fff_ffff),
        (fg1 & 0xffff_ffff).wrapping_sub(0x7fff_ffff),
        (fg1 >> 32).wrapping_sub(0x7fff_ffff),
    ]
}

/// Returns `|a * f + b * g| / 2^31`, and the word of all ones if the sum was negative.
///
/// `f` and `g` are signed values of at most `2^31` in size, and the division is exact.
fn lindiv31abs(a: &[u64; 7], b: &[u64; 7], f: u64, g: u64) -> ([u64; 7], u64) {
    let signed = |x: &[u64; 7], sign: u64| {
        let mut out = [0u64; 8];
        let mut borrow = 0;
        for (o, &w) in out.iter_mut().zip(x) {
            (*o, borrow) = sbb(w ^ sign, sign, borrow);
        }
        out[7] = borrow.wrapping_neg();
        out
    };
    let (sf, sg) = (sgnw(f), sgnw(g));
    let (f, g) = ((f ^ sf).wrapping_sub(sf), (g ^ sg).wrapping_sub(sg));
    let (aa, bb) = (signed(a, sf), signed(b, sg));

    let mut xx = [0u64; 8];
    let mut carry = 0;
    for ((x, &aw), &bw) in xx.iter_mut().zip(&aa).zip(&bb) {
        (*x, carry) = mul2_add(aw, f, bw, g, carry);
    }

    let negative = sgnw(xx[7]);
    let mut borrow = 0;
    for x in &mut xx {
        (*x, borrow) = sbb(*x ^ negative, negative, borrow);
    }

    let mut out = [0u64; 7];
    for (o, pair) in out.iter_mut().zip(xx.windows(2)) {
        *o = (pair[0] >> 31) | (pair[1] << 33);
    }
    (out, negative)
}

/// Returns `u * f + v * g` in the field, for signed `f` and `g` of at most `2^31` in size.
#[allow(clippy::cast_possible_truncation, reason = "the sizes are at most 2^31")]
fn lin(u: &FieldElement, v: &FieldElement, f: u64, g: u64) -> FieldElement {
    let (sf, sg) = (sgnw(f), sgnw(g));
    let (f, g) = ((f ^ sf).wrapping_sub(sf), (g ^ sg).wrapping_sub(sg));
    let uf = u.mulw_unsigned(f as u32).cond_neg(Choice::from((sf & 1) as u8));
    let vg = v.mulw_unsigned(g as u32).cond_neg(Choice::from((sg & 1) as u8));
    uf.add(&vg)
}

/// Returns `1 / y`, and zero for zero.
pub(super) fn invert(y: &FieldElement) -> FieldElement {
    let mut a = [0u64; 7];
    for (word, bytes) in a.iter_mut().zip(y.serialize().as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    let mut b = MODULUS;
    let mut u = FieldElement::ONE;
    let mut v = FieldElement::ZERO;

    for _ in 0..OUTER {
        let (xa, xb) = approximate(&a, &b);
        let [f0, g0, f1, g1] = inner_steps(xa, xb);

        let (na, nega) = lindiv31abs(&a, &b, f0, g0);
        let (nb, negb) = lindiv31abs(&a, &b, f1, g1);
        let (f0, g0) = ((f0 ^ nega).wrapping_sub(nega), (g0 ^ nega).wrapping_sub(nega));
        let (f1, g1) = ((f1 ^ negb).wrapping_sub(negb), (g1 ^ negb).wrapping_sub(negb));
        (u, v) = (lin(&u, &v, f0, g0), lin(&u, &v, f1, g1));
        (a, b) = (na, nb);
    }

    // The proof returns zero unless the GCD in `b` is 1. `p` is prime, so only zero has another
    // GCD, and for zero `v` is still zero here.
    v.mul(&INVERSE_OF_STEPS)
}
