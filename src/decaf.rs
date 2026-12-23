//! An implementation of Decaf448, as specified in [RFC 9496][rfc9496], which provides a
//! prime-order group.
//!
//! # The Decaf448 Group
//!
//! Decaf448 is Mike Hamburg's Decaf scheme applied to Ed448-Goldilocks, a curve of cofactor
//! `4`. Most cryptographic systems require a group of prime order, while an Edwards curve
//! provides a group whose order is a small multiple of a prime. Decaf uses a quotient group
//! to implement a prime-order group on such a curve. See [_Decaf: Eliminating cofactors
//! through point compression_](https://eprint.iacr.org/2015/673.pdf).
//!
//! Decaf448 elements are provided by the [`DecafPoint`] struct.
//!
//! # Encoding and Decoding
//!
//! Encoding is done by converting to and from a [`CompressedDecaf`] struct, which is a typed
//! wrapper around `[u8; 56]`. The format is that of [RFC 9496 §5.3][rfc9496-5.3].
//!
//! # Equality Testing
//!
//! The [`DecafPoint`] struct implements the [`subtle::ConstantTimeEq`] trait for
//! constant-time equality checking, and also uses this to ensure `Eq` equality checking runs
//! in constant time.
//!
//! # Scalars
//!
//! Scalars are represented by the [`DecafScalar`] struct. To construct a scalar, see
//! [`DecafScalar::from_canonical_bytes`] or [`DecafScalar::from_bytes_mod_order_wide`].
//!
//! # Scalar Multiplication
//!
//! Scalar multiplication on Decaf448 elements is provided by:
//!
//! * the `*` operator between a [`DecafScalar`] and a [`DecafPoint`], which performs
//!   constant-time variable-base scalar multiplication.
//!
//! * [`DecafPoint::mul_by_generator`], which performs constant-time fixed-base scalar
//!   multiplication with a precomputed table.
//!
//! * [`DecafPoint::vartime_double_scalar_mul_generator`], which performs variable-time
//!   double-base scalar multiplication.
//!
//! # Random Points and Hashing to Decaf448
//!
//! The Decaf448 group comes equipped with an Elligator map. This is used to implement
//!
//! * `DecafPoint::random()`, which generates random elements from an RNG, enabled by the
//!   `rand_core` feature.
//!
//! * [`DecafPoint::from_uniform_bytes`], the element derivation function of
//!   [RFC 9496 §5.3.4][rfc9496-5.3.4].
//!
//! [rfc9496]: https://www.rfc-editor.org/rfc/rfc9496
//! [rfc9496-5.3]: https://www.rfc-editor.org/rfc/rfc9496#section-5.3
//! [rfc9496-5.3.4]: https://www.rfc-editor.org/rfc/rfc9496#section-5.3.4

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

/// A Decaf448 element serialized as a byte array.
pub type DecafPointBytes = [u8; 56];

/// A `DecafPoint` represents an element of the Decaf448 group.
///
/// Internally, each element is represented by a curve point. Two values are equal if they
/// represent the same element, whatever their coordinates.
#[derive(Clone, Copy)]
pub struct DecafPoint(pub(crate) Point);

impl DecafPoint {
    /// The Decaf448 basepoint, the canonical generator of [RFC 9496 §5][rfc9496-5].
    ///
    /// [rfc9496-5]: https://www.rfc-editor.org/rfc/rfc9496#section-5
    pub const GENERATOR: Self = Self(Point::BASE);

    /// The identity element.
    pub const IDENTITY: Self = Self(Point::IDENTITY);

    /// Return whether this element is the identity element.
    #[must_use]
    pub fn is_identity(&self) -> Choice {
        self.ct_eq(&Self::IDENTITY)
    }

    /// Add this element to itself.
    #[must_use]
    pub fn double(&self) -> Self {
        Self(self.0.point_double())
    }

    /// Compress this element using the Decaf448 encoding.
    #[must_use]
    pub fn compress(&self) -> CompressedDecaf {
        CompressedDecaf(self.0.point_encode())
    }

    /// Construct a `DecafPoint` from 112 bytes of data, as the element derivation function
    /// of [RFC 9496 §5.3.4][rfc9496-5.3.4] specifies.
    ///
    /// If the input bytes are uniformly random, the resulting element is uniformly
    /// distributed over the group, and its discrete log with respect to other elements is
    /// unknown.
    ///
    /// # Implementation
    ///
    /// This function splits the input into two 56-byte halves, applies the Elligator map to
    /// each, and adds the results.
    ///
    /// [rfc9496-5.3.4]: https://www.rfc-editor.org/rfc/rfc9496#section-5.3.4
    #[must_use]
    pub fn from_uniform_bytes(bytes: &[u8; 112]) -> Self {
        Self(Point::point_from_hash_uniform(bytes))
    }

    /// Fixed-base scalar multiplication by the Decaf448 basepoint.
    ///
    /// Uses a precomputed basepoint table, which makes it faster than the `*` operator.
    #[must_use]
    pub fn mul_by_generator(scalar: &DecafScalar) -> Self {
        Self(Point::precomputed_scalarmul(&Precomputed::BASE, &scalar.0))
    }

    /// Compute `a * GENERATOR + b * point` in variable time, where `GENERATOR` is the
    /// Decaf448 basepoint.
    ///
    /// The time depends on all inputs, so they must be public.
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

    /// Return a `DecafPoint` chosen uniformly at random using a user-provided RNG.
    ///
    /// # Inputs
    ///
    /// * `rng`: any RNG which implements the `CryptoRng` interface.
    ///
    /// # Returns
    ///
    /// A random element of the Decaf448 group.
    ///
    /// # Implementation
    ///
    /// Uses [`DecafPoint::from_uniform_bytes`] on 112 bytes of the RNG.
    ///
    /// # Trait function of the same name
    ///
    /// With the `group` feature this type also implements `Group::random`, which takes any
    /// `Rng` and never returns the identity. A plain call selects this function. Name the
    /// trait, as in `<DecafPoint as Group>::random(rng)`, to get the other one.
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
    /// Compress a `DecafPoint` to a byte array.
    fn from(point: DecafPoint) -> Self {
        point.compress().0
    }
}

impl TryFrom<&DecafPointBytes> for DecafPoint {
    type Error = DecodeError;

    /// Attempt to decompress to a `DecafPoint`.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if `bytes` is not the canonical encoding of an element.
    fn try_from(bytes: &DecafPointBytes) -> Result<Self, DecodeError> {
        Option::from(CompressedDecaf(*bytes).decompress()).ok_or(DecodeError)
    }
}

impl TryFrom<&[u8]> for DecafPoint {
    type Error = DecodeError;

    /// Attempt to decompress a slice of bytes to a `DecafPoint`.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if the slice does not have a length of 56, or if it is not
    /// the canonical encoding of an element.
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

/// An error in decoding a point or an element from bytes.
///
/// This error may arise due to:
///
/// * Being given bytes with a length different to what was expected.
///
/// * Bytes that are not the valid encoding of a point or of an element.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeError;

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("the bytes do not encode an element of the group")
    }
}

impl Error for DecodeError {}

/// A Decaf448 element, in compressed wire format.
///
/// The Decaf448 encoding is canonical, so two elements are equal if and only if their
/// encodings are equal. A `CompressedDecaf` may hold bytes that are not a valid encoding.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CompressedDecaf(pub DecafPointBytes);

impl CompressedDecaf {
    /// The compressed form of the identity element.
    pub const IDENTITY: Self = Self([0; 56]);

    /// Attempt to decompress to a [`DecafPoint`].
    ///
    /// # Returns
    ///
    /// * `Some(DecafPoint)` if `self` was the canonical encoding of an element.
    /// * `None` if `self` was not the canonical encoding of an element.
    #[must_use]
    pub fn decompress(&self) -> CtOption<DecafPoint> {
        Point::point_decode(&self.0, Identity::Allow).map(DecafPoint)
    }

    /// View this `CompressedDecaf` as an array of bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &DecafPointBytes {
        &self.0
    }

    /// Copy the bytes of this `CompressedDecaf`.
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

    /// Construct a `CompressedDecaf` from a slice of bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if the input `bytes` slice does not have a length of 56.
    fn try_from(bytes: &[u8]) -> Result<Self, DecodeError> {
        DecafPointBytes::try_from(bytes)
            .map(Self)
            .map_err(|_| DecodeError)
    }
}
