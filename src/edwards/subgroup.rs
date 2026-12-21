//! The subgroup of prime order of Ed448-Goldilocks.

use core::{
    iter::Sum,
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

use super::{CompressedEdwardsY, EdwardsPoint};
use crate::scalars::EdwardsScalar;

/// A point of the subgroup of prime order `l` of Ed448-Goldilocks.
///
/// Every value is in the subgroup: the constructors check it, and the operations keep it.
/// The scalars act on this subgroup as a field does, which they do not on the whole curve.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EdwardsSubgroupPoint(EdwardsPoint);

impl EdwardsSubgroupPoint {
    /// The generator of the subgroup, the point `B` of RFC 8032.
    pub const GENERATOR: Self = Self(EdwardsPoint::GENERATOR);

    /// The identity.
    pub const IDENTITY: Self = Self(EdwardsPoint::IDENTITY);

    /// Returns `point` if it is in the subgroup.
    #[must_use]
    pub fn new(point: EdwardsPoint) -> CtOption<Self> {
        CtOption::new(Self(point), point.is_torsion_free())
    }

    /// Returns `4 * point`, which is in the subgroup for every point of the curve.
    #[must_use]
    pub fn from_cleared_cofactor(point: &EdwardsPoint) -> Self {
        Self(point.double().double())
    }

    /// Returns the point of the subgroup that `bytes` encode.
    #[must_use]
    pub fn decompress(bytes: &CompressedEdwardsY) -> CtOption<Self> {
        bytes.decompress().map(|point| Self(point.to_edwards()))
    }

    /// Returns the encoding of `self`, as in RFC 8032, section 5.2.2.
    #[must_use]
    pub fn compress(&self) -> CompressedEdwardsY {
        self.0.compress()
    }

    /// Returns whether `self` is the identity.
    #[must_use]
    pub fn is_identity(&self) -> Choice {
        self.0.is_identity()
    }

    /// Returns `self + self`.
    #[must_use]
    pub fn double(&self) -> Self {
        Self(self.0.double())
    }
}

impl From<EdwardsSubgroupPoint> for EdwardsPoint {
    fn from(point: EdwardsSubgroupPoint) -> Self {
        point.0
    }
}

impl ConstantTimeEq for EdwardsSubgroupPoint {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl ConditionallySelectable for EdwardsSubgroupPoint {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(EdwardsPoint::conditional_select(&a.0, &b.0, choice))
    }
}

impl Neg for EdwardsSubgroupPoint {
    type Output = Self;

    fn neg(self) -> Self {
        Self(-self.0)
    }
}

impl Sum for EdwardsSubgroupPoint {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::IDENTITY, |sum, point| sum + point)
    }
}

impl<'a> Sum<&'a Self> for EdwardsSubgroupPoint {
    fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.fold(Self::IDENTITY, |sum, point| sum + point)
    }
}

macro_rules! point_op {
    ($op:ident, $method:ident, $assign:ident, $assign_method:ident) => {
        impl $op for EdwardsSubgroupPoint {
            type Output = Self;

            fn $method(self, rhs: Self) -> Self {
                Self(self.0.$method(rhs.0))
            }
        }

        impl $op<&Self> for EdwardsSubgroupPoint {
            type Output = Self;

            fn $method(self, rhs: &Self) -> Self {
                Self(self.0.$method(rhs.0))
            }
        }

        impl $assign for EdwardsSubgroupPoint {
            fn $assign_method(&mut self, rhs: Self) {
                self.0.$assign_method(rhs.0);
            }
        }

        impl $assign<&Self> for EdwardsSubgroupPoint {
            fn $assign_method(&mut self, rhs: &Self) {
                self.0.$assign_method(rhs.0);
            }
        }
    };
}

point_op!(Add, add, AddAssign, add_assign);
point_op!(Sub, sub, SubAssign, sub_assign);

impl Mul<EdwardsScalar> for EdwardsSubgroupPoint {
    type Output = Self;

    fn mul(self, rhs: EdwardsScalar) -> Self {
        Self(self.0 * rhs)
    }
}

impl Mul<&EdwardsScalar> for EdwardsSubgroupPoint {
    type Output = Self;

    fn mul(self, rhs: &EdwardsScalar) -> Self {
        Self(self.0 * rhs)
    }
}

impl MulAssign<EdwardsScalar> for EdwardsSubgroupPoint {
    fn mul_assign(&mut self, rhs: EdwardsScalar) {
        self.0 *= rhs;
    }
}

impl MulAssign<&EdwardsScalar> for EdwardsSubgroupPoint {
    fn mul_assign(&mut self, rhs: &EdwardsScalar) {
        self.0 *= rhs;
    }
}
