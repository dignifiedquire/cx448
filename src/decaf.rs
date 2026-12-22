//! The Decaf448 group of RFC 9496, a group of prime order built on Ed448-Goldilocks.

#[cfg(feature = "group")]
mod group;

use core::{
    error::Error,
    fmt::{self, Debug, Formatter},
    iter::Sum,
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

use crate::point::{Identity, Point, Precomputed};
pub use crate::scalars::{DecafScalar, DecafScalarBytes, WideDecafScalarBytes};

/// The bytes of an encoded element.
pub type DecafPointBytes = [u8; 56];

/// An element of the Decaf448 group.
///
/// Two values are equal if they are the same element, whatever their coordinates.
#[derive(Clone, Copy)]
pub struct DecafPoint(pub(crate) Point);

impl DecafPoint {
    /// The generator of the group.
    pub const GENERATOR: Self = Self(Point::BASE);

    /// The identity of the group.
    pub const IDENTITY: Self = Self(Point::IDENTITY);

    /// Returns whether `self` is the identity.
    #[must_use]
    pub fn is_identity(&self) -> Choice {
        self.ct_eq(&Self::IDENTITY)
    }

    /// Returns `self + self`.
    #[must_use]
    pub fn double(&self) -> Self {
        Self(self.0.point_double())
    }

    /// Returns the encoding of `self`.
    #[must_use]
    pub fn compress(&self) -> CompressedDecaf {
        CompressedDecaf(self.0.point_encode())
    }

    /// Returns the element that the 112 bytes map to, uniform over the group for uniform
    /// bytes. This is the element derivation of RFC 9496, section 5.3.4.
    #[must_use]
    pub fn from_uniform_bytes(bytes: &[u8; 112]) -> Self {
        Self(Point::point_from_hash_uniform(bytes))
    }

    /// Returns `scalar` times the generator, faster than the multiplication operator.
    #[must_use]
    pub fn mul_by_generator(scalar: &DecafScalar) -> Self {
        Self(Point::precomputed_scalarmul(&Precomputed::BASE, &scalar.0))
    }

    /// Returns `a * GENERATOR + b * point`. The time depends on all inputs.
    #[must_use]
    pub fn vartime_double_scalar_mul_generator(
        a: &DecafScalar,
        point: &Self,
        b: &DecafScalar,
    ) -> Self {
        Self(Point::base_double_scalarmul_non_secret(
            &a.0, &point.0, &b.0,
        ))
    }

    /// Returns an element drawn from `rng`, uniform over the group.
    #[cfg(feature = "rand_core")]
    pub fn random<R: rand_core::CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut bytes = [0; 112];
        rng.fill_bytes(&mut bytes);
        let point = Self::from_uniform_bytes(&bytes);
        crate::point::decaf_bzero!(bytes);
        point
    }
}

impl Default for DecafPoint {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl Debug for DecafPoint {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DecafPoint").field(&self.compress()).finish()
    }
}

impl ConstantTimeEq for DecafPoint {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.point_eq(&other.0)
    }
}

impl ConditionallySelectable for DecafPoint {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(Point::point_cond_sel(&a.0, &b.0, choice))
    }
}

impl PartialEq for DecafPoint {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for DecafPoint {}

impl Neg for DecafPoint {
    type Output = Self;

    fn neg(self) -> Self {
        Self(self.0.point_negate())
    }
}

impl Neg for &DecafPoint {
    type Output = DecafPoint;

    fn neg(self) -> DecafPoint {
        DecafPoint(self.0.point_negate())
    }
}

macro_rules! point_op {
    ($op:ident, $method:ident, $assign:ident, $assign_method:ident, $inner:ident) => {
        impl $op<&DecafPoint> for &DecafPoint {
            type Output = DecafPoint;

            fn $method(self, rhs: &DecafPoint) -> DecafPoint {
                DecafPoint(self.0.$inner(&rhs.0))
            }
        }

        impl $op<DecafPoint> for DecafPoint {
            type Output = DecafPoint;

            fn $method(self, rhs: DecafPoint) -> DecafPoint {
                DecafPoint(self.0.$inner(&rhs.0))
            }
        }

        impl $op<&DecafPoint> for DecafPoint {
            type Output = DecafPoint;

            fn $method(self, rhs: &DecafPoint) -> DecafPoint {
                DecafPoint(self.0.$inner(&rhs.0))
            }
        }

        impl $op<DecafPoint> for &DecafPoint {
            type Output = DecafPoint;

            fn $method(self, rhs: DecafPoint) -> DecafPoint {
                DecafPoint(self.0.$inner(&rhs.0))
            }
        }

        impl $assign<DecafPoint> for DecafPoint {
            fn $assign_method(&mut self, rhs: DecafPoint) {
                self.0 = self.0.$inner(&rhs.0);
            }
        }

        impl $assign<&DecafPoint> for DecafPoint {
            fn $assign_method(&mut self, rhs: &DecafPoint) {
                self.0 = self.0.$inner(&rhs.0);
            }
        }
    };
}

point_op!(Add, add, AddAssign, add_assign, point_add);
point_op!(Sub, sub, SubAssign, sub_assign, point_sub);

impl Mul<&DecafScalar> for &DecafPoint {
    type Output = DecafPoint;

    fn mul(self, scalar: &DecafScalar) -> DecafPoint {
        DecafPoint(self.0.point_scalarmul(&scalar.0))
    }
}

impl Mul<DecafScalar> for DecafPoint {
    type Output = Self;

    fn mul(self, scalar: DecafScalar) -> Self {
        Self(self.0.point_scalarmul(&scalar.0))
    }
}

impl Mul<&DecafScalar> for DecafPoint {
    type Output = Self;

    fn mul(self, scalar: &DecafScalar) -> Self {
        Self(self.0.point_scalarmul(&scalar.0))
    }
}

impl Mul<DecafScalar> for &DecafPoint {
    type Output = DecafPoint;

    fn mul(self, scalar: DecafScalar) -> DecafPoint {
        DecafPoint(self.0.point_scalarmul(&scalar.0))
    }
}

impl Mul<&DecafPoint> for &DecafScalar {
    type Output = DecafPoint;

    fn mul(self, point: &DecafPoint) -> DecafPoint {
        DecafPoint(point.0.point_scalarmul(&self.0))
    }
}

impl Mul<DecafPoint> for DecafScalar {
    type Output = DecafPoint;

    fn mul(self, point: DecafPoint) -> DecafPoint {
        DecafPoint(point.0.point_scalarmul(&self.0))
    }
}

impl MulAssign<DecafScalar> for DecafPoint {
    fn mul_assign(&mut self, scalar: DecafScalar) {
        self.0 = self.0.point_scalarmul(&scalar.0);
    }
}

impl MulAssign<&DecafScalar> for DecafPoint {
    fn mul_assign(&mut self, scalar: &DecafScalar) {
        self.0 = self.0.point_scalarmul(&scalar.0);
    }
}

impl Sum for DecafPoint {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::IDENTITY, |sum, point| sum + point)
    }
}

impl<'a> Sum<&'a Self> for DecafPoint {
    fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.fold(Self::IDENTITY, |sum, point| sum + point)
    }
}

impl From<DecafPoint> for DecafPointBytes {
    fn from(point: DecafPoint) -> Self {
        point.compress().0
    }
}

impl TryFrom<&DecafPointBytes> for DecafPoint {
    type Error = DecodeError;

    fn try_from(bytes: &DecafPointBytes) -> Result<Self, DecodeError> {
        Option::from(CompressedDecaf(*bytes).decompress()).ok_or(DecodeError)
    }
}

impl TryFrom<&[u8]> for DecafPoint {
    type Error = DecodeError;

    fn try_from(bytes: &[u8]) -> Result<Self, DecodeError> {
        let bytes = DecafPointBytes::try_from(bytes).map_err(|_| DecodeError)?;
        Self::try_from(&bytes)
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for DecafPoint {
    fn zeroize(&mut self) {
        self.0.zeroize();
        self.0 = Point::IDENTITY;
    }
}

/// Bytes that do not encode an element.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeError;

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("the bytes do not encode an element of the group")
    }
}

impl Error for DecodeError {}

/// The encoding of an element of the Decaf448 group, which may be invalid.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CompressedDecaf(pub DecafPointBytes);

impl CompressedDecaf {
    /// The encoding of the identity.
    pub const IDENTITY: Self = Self([0; 56]);

    /// Returns the element with this encoding, or none if the encoding is invalid.
    #[must_use]
    pub fn decompress(&self) -> CtOption<DecafPoint> {
        Point::point_decode(&self.0, Identity::Allow).map(DecafPoint)
    }

    /// Returns the bytes of the encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &DecafPointBytes {
        &self.0
    }

    /// Returns the bytes of the encoding.
    #[must_use]
    pub fn to_bytes(&self) -> DecafPointBytes {
        self.0
    }
}

impl Default for CompressedDecaf {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl ConstantTimeEq for CompressedDecaf {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl AsRef<DecafPointBytes> for CompressedDecaf {
    fn as_ref(&self) -> &DecafPointBytes {
        &self.0
    }
}

impl From<DecafPointBytes> for CompressedDecaf {
    fn from(bytes: DecafPointBytes) -> Self {
        Self(bytes)
    }
}

impl TryFrom<&[u8]> for CompressedDecaf {
    type Error = DecodeError;

    fn try_from(bytes: &[u8]) -> Result<Self, DecodeError> {
        DecafPointBytes::try_from(bytes)
            .map(Self)
            .map_err(|_| DecodeError)
    }
}
