//! The field of integers modulo `p = 2^448 - 2^224 - 1`.

mod limb56;

use core::ops::{Add, Mul, Neg, Sub};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use limb56::Limbs;

/// An element of the field of integers modulo `p = 2^448 - 2^224 - 1`.
///
/// An addition takes the results of other operations and returns limbs below `2^58`. Every
/// other operation takes limbs below `2^60`, or `2^57` to subtract, and returns them below `2^57`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FieldElement(Limbs);

impl FieldElement {
    /// The additive identity.
    pub(crate) const ZERO: Self = Self(limb56::ZERO);

    /// The multiplicative identity.
    pub(crate) const ONE: Self = Self(limb56::ONE);

    /// Returns the element with the given little-endian bytes, reduced modulo `p`.
    pub(crate) fn from_bytes(bytes: &[u8; 56]) -> Self {
        Self(limb56::from_bytes(bytes))
    }

    /// Returns the little-endian bytes of the canonical representative.
    pub(crate) fn to_bytes(self) -> [u8; 56] {
        limb56::to_bytes(&self.0)
    }

    /// Returns `self * self`.
    pub(crate) fn square(&self) -> Self {
        Self(limb56::square(&self.0))
    }

    /// Returns `self^(2^n)`, for `n` of at least one.
    pub(crate) fn square_n(&self, n: u32) -> Self {
        let mut out = self.square();
        for _ in 1..n {
            out = out.square();
        }
        out
    }

    /// Returns `self * b`.
    pub(crate) fn mul_small(&self, b: u32) -> Self {
        Self(limb56::mul_small(&self.0, b))
    }

    /// Returns `self^((p - 3) / 4)`, the inverse square root of a nonzero square up to sign.
    pub(crate) fn inverse_square_root(&self) -> Self {
        // The chain of `gf_isr` in libdecaf: 445 squarings and 12 multiplications.
        let x = self;
        let x2 = &x.square() * x; // 2^2 - 1
        let x3 = &x2.square() * x; // 2^3 - 1
        let x6 = &x3.square_n(3) * &x3; // 2^6 - 1
        let x9 = &x6.square_n(3) * &x3; // 2^9 - 1
        let x18 = &x9.square_n(9) * &x9; // 2^18 - 1
        let x19 = &x18.square() * x; // 2^19 - 1
        let x37 = &x19.square_n(18) * &x18; // 2^37 - 1
        let x74 = &x37.square_n(37) * &x37; // 2^74 - 1
        let x111 = &x74.square_n(37) * &x37; // 2^111 - 1
        let x222 = &x111.square_n(111) * &x111; // 2^222 - 1
        let x223 = &x222.square() * x; // 2^223 - 1
        &x223.square_n(223) * &x222 // 2^446 - 2^222 - 1
    }

    /// Returns `1 / self`, or zero for zero.
    pub(crate) fn invert(&self) -> Self {
        // With s = self^2, s^((p - 3) / 4) is self^((p - 3) / 2), and its square times self
        // is self^(p - 2).
        let r = self.square().inverse_square_root();
        &r.square() * self
    }

    /// Returns whether `self` is zero.
    pub(crate) fn is_zero(&self) -> Choice {
        self.ct_eq(&Self::ZERO)
    }

    /// Returns whether the canonical representative is odd.
    pub(crate) fn is_odd(&self) -> Choice {
        Choice::from(self.to_bytes()[0] & 1)
    }
}

impl Add<&FieldElement> for &FieldElement {
    type Output = FieldElement;

    fn add(self, rhs: &FieldElement) -> FieldElement {
        FieldElement(limb56::add(&self.0, &rhs.0))
    }
}

impl Sub<&FieldElement> for &FieldElement {
    type Output = FieldElement;

    fn sub(self, rhs: &FieldElement) -> FieldElement {
        FieldElement(limb56::sub(&self.0, &rhs.0))
    }
}

impl Neg for &FieldElement {
    type Output = FieldElement;

    fn neg(self) -> FieldElement {
        FieldElement(limb56::sub(&limb56::ZERO, &self.0))
    }
}

impl Mul<&FieldElement> for &FieldElement {
    type Output = FieldElement;

    fn mul(self, rhs: &FieldElement) -> FieldElement {
        FieldElement(limb56::mul(&self.0, &rhs.0))
    }
}

impl ConditionallySelectable for FieldElement {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(core::array::from_fn(|i| {
            u64::conditional_select(&a.0[i], &b.0[i], choice)
        }))
    }
}

impl ConstantTimeEq for FieldElement {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.to_bytes().ct_eq(&other.to_bytes())
    }
}

#[cfg(test)]
mod tests;
