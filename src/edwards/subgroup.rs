//! The subgroup of prime order of Ed448-Goldilocks.

use core::{
    iter::Sum,
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

use super::{CompressedEdwardsY, EdwardsPoint};
use crate::scalars::EdwardsScalar;

/// An `EdwardsSubgroupPoint` represents a point in the prime-order subgroup of
/// Ed448-Goldilocks.
///
/// Internally, an `EdwardsSubgroupPoint` is a wrapper type around [`EdwardsPoint`]. The
/// constructors check that the point is in the subgroup, and the operations keep it there.
/// The scalars act on this subgroup as a field does, which they do not on the whole curve.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EdwardsSubgroupPoint(EdwardsPoint);

impl EdwardsSubgroupPoint {
    /// The Ed448 basepoint, which generates the prime-order subgroup.
    pub const GENERATOR: Self = Self(EdwardsPoint::GENERATOR);

    /// The identity element.
    pub const IDENTITY: Self = Self(EdwardsPoint::IDENTITY);

    /// Construct an `EdwardsSubgroupPoint` from an [`EdwardsPoint`].
    ///
    /// Returns `None` if the point has a nonzero torsion component.
    #[must_use]
    pub fn new(point: EdwardsPoint) -> CtOption<Self> {
        CtOption::new(Self(point), point.is_torsion_free())
    }

    /// Multiply an [`EdwardsPoint`] by the cofactor `4`.
    ///
    /// The result is in the prime-order subgroup for every point of the curve.
    #[must_use]
    pub fn from_cleared_cofactor(point: &EdwardsPoint) -> Self {
        Self(point.double().double())
    }

    /// Attempt to decompress to an `EdwardsSubgroupPoint`.
    ///
    /// Returns `None` if [`CompressedEdwardsY::decompress`] fails.
    #[must_use]
    pub fn decompress(bytes: &CompressedEdwardsY) -> CtOption<Self> {
        bytes.decompress().map(|point| Self(point.to_edwards()))
    }

    /// Compress this point to [`CompressedEdwardsY`] format.
    #[must_use]
    pub fn compress(&self) -> CompressedEdwardsY {
        self.0.compress()
    }

    /// Return whether this point is the identity element.
    #[must_use]
    pub fn is_identity(&self) -> Choice {
        self.0.is_identity()
    }

    /// Add this point to itself.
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
