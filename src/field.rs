//! The field of integers modulo `p = 2^448 - 2^224 - 1`.
//!
//! The functions follow `field.h`, `f_generic.tmpl.c` and `p448/f_arithmetic.c` of libdecaf
//! (Copyright (c) 2014 Cryptography Research, Inc., MIT License), and keep their names.

#![allow(
    clippy::must_use_candidate,
    clippy::return_self_not_must_use,
    reason = "the functions keep the shape of libdecaf"
)]
#![cfg_attr(
    not(feature = "hazmat"),
    allow(unreachable_pub, reason = "the hazmat feature exports the items")
)]
#![cfg_attr(
    not(any(feature = "hazmat", test)),
    allow(dead_code, reason = "the public types do not use every function")
)]

use core::{array, hint};

use arch::{DoubleWord, LIMB_BITS, Limbs, MODULUS, SignedDoubleWord, Word};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

/// Declares a backend this build does not use, for the tests of its arithmetic.
macro_rules! other_arch {
    ($arch:ident) => {
        #[cfg(test)]
        #[allow(dead_code, reason = "the tests call only the arithmetic")]
        mod $arch;
    };
}

cpubits::cpubits! {
    16 | 32 => {
        mod arch_32;
        use arch_32 as arch;
        other_arch!(arch_ref64);
        other_arch!(arch_x86_64);

        // The small multiplication of this backend takes 28 bits, and the GCD needs 32.
        fn invert(x: &FieldElement) -> FieldElement {
            x.invert_fermat()
        }
    }
    64 => {
        mod gcd;
        use gcd::invert;

        #[cfg(target_arch = "x86_64")]
        mod arch_x86_64;
        #[cfg(target_arch = "x86_64")]
        use arch_x86_64 as arch;
        #[cfg(target_arch = "x86_64")]
        other_arch!(arch_ref64);

        #[cfg(not(target_arch = "x86_64"))]
        mod arch_ref64;
        #[cfg(not(target_arch = "x86_64"))]
        use arch_ref64 as arch;
        #[cfg(not(target_arch = "x86_64"))]
        other_arch!(arch_x86_64);

        other_arch!(arch_32);
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[allow(
    unsafe_code,
    reason = "the AVX2 intrinsics need a detected target feature"
)]
pub mod avx2;

/// The bytes of a serialized element.
pub const SER_BYTES: usize = 56;

/// The low bits of a limb.
const LIMB_MASK: Word = (1 << LIMB_BITS) - 1;

/// The result of [`FieldElement::isr`] for an input `x`.
#[derive(Clone, Copy, Debug)]
pub struct InverseSquareRoot {
    /// `a` with `a^2 * x = 1` if `x` is a nonzero square, with `a^2 * x = -1` if `x` is not a
    /// square, and zero if `x` is zero.
    pub root: FieldElement,
    /// Whether `x` is a nonzero square.
    pub is_square: Choice,
}

/// An element of the field of integers modulo `p = 2^448 - 2^224 - 1`.
#[derive(Clone, Copy, Debug)]
pub struct FieldElement(Limbs);

impl FieldElement {
    /// The additive identity.
    pub const ZERO: Self = Self(arch::ZERO);

    /// The multiplicative identity.
    pub const ONE: Self = Self(arch::ONE);

    /// Unreduced additions an operand of a multiplication tolerates.
    pub const HEADROOM: u32 = arch::HEADROOM;

    /// Returns the element with the given limbs of 56 bits, in little-endian order.
    pub const fn literal(limbs: [u64; 8]) -> Self {
        Self(arch::literal(limbs))
    }

    /// Returns `self` with the carries of its limbs propagated once.
    pub fn weak_reduce(&self) -> Self {
        Self(arch::weak_reduce(&self.0))
    }

    /// Returns the canonical representative.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "the carries fit a limb, and the masks keep the low bits"
    )]
    pub fn strong_reduce(&self) -> Self {
        // The total is less than 2p after this.
        let mut a = arch::weak_reduce(&self.0);

        // Compute the total minus p. The carry is -1 if the total was below p.
        let mut scarry: SignedDoubleWord = 0;
        for (limb, modulus) in a.iter_mut().zip(MODULUS) {
            scarry = scarry + SignedDoubleWord::from(*limb) - SignedDoubleWord::from(modulus);
            *limb = (scarry as Word) & LIMB_MASK;
            scarry >>= LIMB_BITS;
        }
        debug_assert!(scarry == 0 || scarry == -1);

        // Add p back in that case.
        let scarry_0 = scarry as Word;
        let mut carry: DoubleWord = 0;
        for (limb, modulus) in a.iter_mut().zip(MODULUS) {
            carry = carry + DoubleWord::from(*limb) + DoubleWord::from(scarry_0 & modulus);
            *limb = (carry as Word) & LIMB_MASK;
            carry >>= LIMB_BITS;
        }
        debug_assert!((carry as Word).wrapping_add(scarry_0) == 0);
        Self(a)
    }

    /// Returns `self + b`.
    pub fn add(&self, b: &Self) -> Self {
        Self(arch::weak_reduce(&arch::add_raw(&self.0, &b.0)))
    }

    /// Returns `self - b`.
    pub fn sub(&self, b: &Self) -> Self {
        let c = arch::bias(&arch::sub_raw(&self.0, &b.0), 2);
        Self(arch::weak_reduce(&c))
    }

    /// Returns `self + b` without reducing.
    pub fn add_nr(&self, b: &Self) -> Self {
        Self(arch::add_raw(&self.0, &b.0))
    }

    /// Returns `self - b`, biased by `2p` without reducing.
    pub fn sub_nr(&self, b: &Self) -> Self {
        self.subx_nr(b, 2)
    }

    /// Returns `self - b`, biased by `amt * p` without reducing.
    pub fn subx_nr(&self, b: &Self, amt: u32) -> Self {
        let c = arch::bias(&arch::sub_raw(&self.0, &b.0), amt);
        if arch::HEADROOM < amt + 1 {
            Self(arch::weak_reduce(&c))
        } else {
            Self(c)
        }
    }

    /// Returns `self * b`.
    pub fn mul(&self, b: &Self) -> Self {
        Self(arch::mul(&self.0, &b.0))
    }

    /// Returns `self * self`.
    pub fn sqr(&self) -> Self {
        Self(arch::sqr(&self.0))
    }

    /// Returns `self^(2^n)`, for `n` of at least one.
    pub fn sqrn(&self, n: u32) -> Self {
        debug_assert!(n > 0);
        // The squaring is inlined here, so that the limbs stay in registers from one squaring to
        // the next. As a call, each squaring passes its result through memory.
        let mut y = self.0;
        for _ in 0..n {
            y = arch::sqr(&y);
        }
        Self(y)
    }

    /// Returns `self * w`.
    pub fn mulw_unsigned(&self, w: u32) -> Self {
        Self(arch::mulw_unsigned(&self.0, w))
    }

    /// Returns `self * W`. `W` is a constant, so that its sign decides the code and not the
    /// time.
    pub fn mulw<const W: i32>(&self) -> Self {
        let c = self.mulw_unsigned(W.unsigned_abs());
        if W > 0 { c } else { Self::ZERO.sub(&c) }
    }

    /// Returns the inverse square root of `self`, and whether `self` has one.
    pub fn isr(&self) -> InverseSquareRoot {
        let x = self;
        let l1 = x.sqr();
        let l2 = x.mul(&l1);
        let l1 = l2.sqr();
        let l2 = x.mul(&l1);
        let l1 = l2.sqrn(3);
        let l0 = l2.mul(&l1);
        let l1 = l0.sqrn(3);
        let l0 = l2.mul(&l1);
        let l2 = l0.sqrn(9);
        let l1 = l0.mul(&l2);
        let l0 = l1.sqr();
        let l2 = x.mul(&l0);
        let l0 = l2.sqrn(18);
        let l2 = l1.mul(&l0);
        let l0 = l2.sqrn(37);
        let l1 = l2.mul(&l0);
        let l0 = l1.sqrn(37);
        let l1 = l2.mul(&l0);
        let l0 = l1.sqrn(111);
        let l2 = l1.mul(&l0);
        let l0 = l2.sqr();
        let l1 = x.mul(&l0);
        let l0 = l1.sqrn(223);
        let l1 = l2.mul(&l0);
        let l2 = l1.sqr();
        let l0 = l2.mul(x);
        InverseSquareRoot {
            root: l1,
            is_square: l0.eq(&Self::ONE),
        }
    }

    /// Returns `1 / self`, or zero for zero.
    pub fn invert(&self) -> Self {
        invert(self)
    }

    /// Returns `1 / self` by the chain of libdecaf's `gf_invert`, and zero for zero.
    pub(crate) fn invert_fermat(&self) -> Self {
        let t1 = self.sqr();
        // +-1/sqrt(x^2) = +-1/x
        let t2 = t1.isr().root;
        let t1 = t2.sqr();
        t1.mul(self)
    }

    /// Returns whether `self` equals `b`.
    pub fn eq(&self, b: &Self) -> Choice {
        let c = self.sub(b).strong_reduce();
        let ret = c.0.iter().fold(0, |ret, limb| ret | limb);
        // Without the barrier, x86-64 compilers test the limbs with `movmskps`, which BINSEC
        // cannot analyse.
        hint::black_box(ret).ct_eq(&0)
    }

    /// Returns the low bit of the canonical representative.
    #[allow(clippy::cast_possible_truncation, reason = "the value is a single bit")]
    pub fn lobit(&self) -> Choice {
        let y = self.strong_reduce();
        let [low, ..] = y.0;
        Choice::from((low & 1) as u8)
    }

    /// Returns `self * QNR`, the negation, since `p = 7 mod 8`.
    pub fn mul_qnr(&self) -> Self {
        Self::ZERO.sub(self)
    }

    /// Returns `self / QNR`, the negation, since `p = 7 mod 8`.
    pub fn div_qnr(&self) -> Self {
        Self::ZERO.sub(self)
    }

    /// Returns `z` if `is_z` is set, and `y` otherwise.
    pub fn cond_sel(y: &Self, z: &Self, is_z: Choice) -> Self {
        Self::conditional_select(y, z, is_z)
    }

    /// Sets in `self` the bits of `b` that `mask` selects.
    pub(crate) fn or_masked(&mut self, b: &Self, mask: Word) {
        for (limb, other) in self.0.iter_mut().zip(b.0) {
            *limb |= other & mask;
        }
    }

    /// Returns `-self` if `neg` is set, and `self` otherwise.
    pub fn cond_neg(&self, neg: Choice) -> Self {
        let y = Self::ZERO.sub(self);
        Self::cond_sel(self, &y, neg)
    }

    /// Exchanges `x` and `y` if `swap` is set.
    pub fn cond_swap(x: &mut Self, y: &mut Self, swap: Choice) {
        Self::conditional_swap(x, y, swap);
    }

    /// Returns the little-endian bytes of the canonical representative.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "each step writes the low byte of the buffer"
    )]
    pub fn serialize(&self) -> [u8; SER_BYTES] {
        let red = self.strong_reduce();
        let mut serial = [0; SER_BYTES];
        let mut limbs = red.0.iter();
        let mut fill = 0;
        let mut buffer: DoubleWord = 0;
        for byte in &mut serial {
            if fill < 8
                && let Some(limb) = limbs.next()
            {
                buffer |= DoubleWord::from(*limb) << fill;
                fill += LIMB_BITS;
            }
            *byte = buffer as u8;
            fill -= 8;
            buffer >>= 8;
        }
        serial
    }

    /// Returns the element with the given little-endian bytes, or none if they are not below
    /// `p`.
    pub fn deserialize(serial: &[u8; SER_BYTES]) -> CtOption<Self> {
        let (x, is_canonical) = Self::deserialize_with_flag(serial);
        CtOption::new(x, is_canonical)
    }

    /// Returns the element with the given little-endian bytes, which may be `p` or more.
    pub fn deserialize_reduce(serial: &[u8; SER_BYTES]) -> Self {
        let (x, _) = Self::deserialize_with_flag(serial);
        x
    }

    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "the masks keep the low bits, and the carry is 0 or -1"
    )]
    fn deserialize_with_flag(serial: &[u8; SER_BYTES]) -> (Self, Choice) {
        let mut x = arch::ZERO;
        let mut bytes = serial.iter();
        let mut fill = 0;
        let mut buffer: DoubleWord = 0;
        let mut scarry: SignedDoubleWord = 0;
        let last = x.len() - 1;
        for (i, (limb, modulus)) in x.iter_mut().zip(MODULUS).enumerate() {
            while fill < LIMB_BITS {
                let Some(sj) = bytes.next() else { break };
                buffer |= DoubleWord::from(*sj) << fill;
                fill += 8;
            }
            *limb = if i < last {
                (buffer as Word) & LIMB_MASK
            } else {
                buffer as Word
            };
            fill -= LIMB_BITS;
            buffer >>= LIMB_BITS;
            scarry = (scarry + SignedDoubleWord::from(*limb) - SignedDoubleWord::from(modulus))
                >> Word::BITS;
        }
        let succ = (buffer as Word).ct_eq(&0) & !(scarry as Word).ct_eq(&0);
        (Self(x), succ)
    }
}

impl Default for FieldElement {
    fn default() -> Self {
        Self::ZERO
    }
}

impl ConditionallySelectable for FieldElement {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(array::from_fn(|i| {
            Word::conditional_select(&a.0[i], &b.0[i], choice)
        }))
    }

    /// Swaps in one pass, as `constant_time_cond_swap` of libdecaf.
    fn conditional_swap(a: &mut Self, b: &mut Self, choice: Choice) {
        let mask = Word::conditional_select(&0, &Word::MAX, choice);
        for (x, y) in a.0.iter_mut().zip(b.0.iter_mut()) {
            let both = (*x ^ *y) & mask;
            *x ^= both;
            *y ^= both;
        }
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for FieldElement {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests;
