//! Group operations for Ed448-Goldilocks, the Edwards curve
//! `x^2 + y^2 = 1 - 39081 * x^2 * y^2` of [RFC 8032][rfc8032].
//!
//! ## Encoding and Decoding
//!
//! Encoding is done by converting to and from a [`CompressedEdwardsY`] struct, which is a
//! typed wrapper around `[u8; 57]`. The format is that of [RFC 8032 §5.2.2][rfc8032-5.2.2].
//!
//! ## Equality Testing
//!
//! The [`EdwardsPoint`] struct implements the [`subtle::ConstantTimeEq`] trait for
//! constant-time equality checking, and also uses this to ensure `Eq` equality checking runs
//! in constant time.
//!
//! ## Cofactor-related functions
//!
//! The order of the group of points on the curve is `4 * l` for a prime `l`. The points
//! whose order divides `4` form the torsion subgroup, and the points whose order divides `l`
//! form the prime-order subgroup.
//!
//! To test if a point is in the prime-order subgroup, use
//! [`EdwardsPoint::is_torsion_free`].
//!
//! To multiply by the cofactor, use [`EdwardsSubgroupPoint::from_cleared_cofactor`].
//!
//! The [`EdwardsSubgroupPoint`] struct holds a point that is known to be in the prime-order
//! subgroup. To avoid dealing with cofactors entirely, consider using
//! [Decaf448](crate::decaf).
//!
//! ## Scalars
//!
//! Scalars are represented by the [`EdwardsScalar`] struct. To construct a scalar, see
//! [`EdwardsScalar::from_canonical_bytes`] or [`EdwardsScalar::from_bytes_mod_order_wide`].
//!
//! ## Scalar Multiplication
//!
//! Scalar multiplication on Edwards points is provided by the `*` operator between an
//! [`EdwardsScalar`] and an [`EdwardsPoint`], which performs constant-time variable-base
//! scalar multiplication.
//!
//! ## Implementation
//!
//! The Edwards arithmetic is implemented using the extended coordinates of Hisil, Wong,
//! Carter, and Dawson, and the corresponding complete formulas.
//!
//! ## Validity Checking
//!
//! There is no function for checking whether a point is valid. Instead, the
//! [`EdwardsPoint`] struct is guaranteed to hold a valid point on the curve. An
//! [`EdwardsPoint`] can only be created via successful decompression of a compressed point,
//! or else by operations on other valid points.
//!
//! [rfc8032]: https://www.rfc-editor.org/rfc/rfc8032
//! [rfc8032-5.2.2]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2.2

#[cfg(feature = "group")]
mod group;
mod subgroup;
#[cfg(test)]
mod tests;

use core::{
    array,
    fmt::{self, Debug, Formatter},
    iter::Sum,
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};

pub use subgroup::EdwardsSubgroupPoint;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

pub use crate::scalars::{EdwardsScalar, EdwardsScalarBytes, WideEdwardsScalarBytes};
use crate::{
    decaf::DecodeError,
    field::FieldElement,
    montgomery::MontgomeryPoint,
    scalar::{SCALAR_SER_BYTES, Scalar},
};

/// An Ed448-Goldilocks point serialized as a byte array.
pub type PointBytes = [u8; 57];

/// The coefficient `d` of the curve, RFC 8032, section 5.2.
const EDWARDS_D: i32 = -39081;

/// The bits of a digit of the scalar multiplication, `k` of Algorithm 14.82 in the Handbook of
/// Applied Cryptography.
///
/// By Table 14.16 of the handbook a multiplication costs `2^k - 2 + 448 / k` additions: 126 for
/// `k = 4` and 120 for `k = 5`, the minimum. Two digits of four bits fill a byte.
const WINDOW_BITS: usize = 4;

/// An `EdwardsPoint` represents a point on Ed448-Goldilocks.
///
/// The point may be anywhere in the group of order `4 * l`, and the operations are correct
/// on all of it. An [`EdwardsSubgroupPoint`] is restricted to the prime-order subgroup.
///
/// Internally the point is held in the extended coordinates `(x / z, y / z)` with
/// `t = x * y / z`. Two values are equal if they are the same point, whatever their
/// coordinates.
#[derive(Clone, Copy)]
pub struct EdwardsPoint {
    x: FieldElement,
    y: FieldElement,
    z: FieldElement,
    t: FieldElement,
}

impl EdwardsPoint {
    /// The Ed448 basepoint, the point `B` of [RFC 8032 §5.2][rfc8032-5.2], which generates
    /// the prime-order subgroup.
    ///
    /// [rfc8032-5.2]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2
    pub const GENERATOR: Self = Self {
        x: AffinePoint::GENERATOR.x,
        y: AffinePoint::GENERATOR.y,
        z: FieldElement::ONE,
        t: FieldElement::literal([
            0x0006_624e_82af_95f3,
            0x00a0_7d85_662d_1deb,
            0x0090_b5b2_7da1_f78f,
            0x00e2_356d_58f1_79de,
            0x0084_51d2_60d7_1667,
            0x0091_c9c5_056a_183f,
            0x006c_cec3_9d2d_508d,
            0x00c7_5eb5_8aee_221c,
        ]),
    };

    /// The identity element, the point `(0, 1)`.
    pub const IDENTITY: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ONE,
        z: FieldElement::ONE,
        t: FieldElement::ZERO,
    };

    /// Return whether this point is the identity element.
    #[must_use]
    pub fn is_identity(&self) -> Choice {
        self.ct_eq(&Self::IDENTITY)
    }

    /// Add this point to itself.
    #[must_use]
    pub fn double(&self) -> Self {
        let a = self.x.sqr();
        let b = self.y.sqr();
        let c = self.z.sqr();
        let c = c.add(&c);
        let e = self.x.add(&self.y).sqr().sub(&a).sub(&b);
        let g = a.add(&b);
        let f = g.sub(&c);
        let h = a.sub(&b);
        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    /// Determine if this point is "torsion-free", i.e., is contained in the prime-order
    /// subgroup.
    ///
    /// # Returns
    ///
    /// * `true` if `self` has zero torsion component and is in the prime-order subgroup.
    /// * `false` if `self` has a nonzero torsion component and is not in the prime-order
    ///   subgroup.
    #[must_use]
    pub fn is_torsion_free(&self) -> Choice {
        let order_minus_one = Scalar::ZERO.sub(&Scalar::ONE).encode();
        self.mul_bytes(&order_minus_one)
            .add_point(self)
            .is_identity()
    }

    /// Dehomogenize to an [`AffinePoint`].
    #[must_use]
    pub fn to_affine(&self) -> AffinePoint {
        let z_inverse = self.z.invert();
        AffinePoint {
            x: self.x.mul(&z_inverse),
            y: self.y.mul(&z_inverse),
        }
    }

    /// Compress this point to [`CompressedEdwardsY`] format.
    #[must_use]
    pub fn compress(&self) -> CompressedEdwardsY {
        self.to_affine().compress()
    }

    /// Convert this `EdwardsPoint` to the corresponding [`MontgomeryPoint`] on Curve448.
    ///
    /// The conversion is the 4-isogeny of [RFC 7748 §4.2][rfc7748-4.2]. It has exceptional
    /// cases: a point with `x = 0`, such as the identity, is sent to the point `u = 0`.
    ///
    /// Note that this is a one-way conversion, since the Montgomery model does not retain
    /// sign information.
    ///
    /// [rfc7748-4.2]: https://www.rfc-editor.org/rfc/rfc7748#section-4.2
    #[must_use]
    pub fn to_montgomery(&self) -> MontgomeryPoint {
        let u = self.y.mul(&self.x.invert()).sqr();
        MontgomeryPoint(u.serialize())
    }

    /// Returns `self + rhs`, by the unified addition of Hisil, Wong, Carter and Dawson,
    /// "Twisted Edwards curves revisited", section 3.1.
    ///
    /// The section states that the formulas are complete when `a` is a square and `d` is not.
    /// Here `a = 1`, and Hamburg, "Ed448-Goldilocks, a new elliptic curve", section 4, states
    /// that `d` is not a square.
    fn add_point(&self, rhs: &Self) -> Self {
        let a = self.x.mul(&rhs.x);
        let b = self.y.mul(&rhs.y);
        let c = self.t.mul(&rhs.t).mulw::<EDWARDS_D>();
        let d = self.z.mul(&rhs.z);
        let e = self.x.add(&self.y).mul(&rhs.x.add(&rhs.y)).sub(&a).sub(&b);
        let f = d.sub(&c);
        let g = d.add(&c);
        let h = b.sub(&a);
        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    fn sub_point(&self, rhs: &Self) -> Self {
        self.add_point(&rhs.negate())
    }

    fn negate(&self) -> Self {
        Self {
            x: FieldElement::ZERO.sub(&self.x),
            y: self.y,
            z: self.z,
            t: FieldElement::ZERO.sub(&self.t),
        }
    }

    /// Returns `self` times the little-endian integer `scalar`, in time independent of it.
    ///
    /// This is the left-to-right k-ary method, Algorithm 14.82 of the Handbook of Applied
    /// Cryptography, with a lookup that reads every entry of the table.
    fn mul_bytes(&self, scalar: &[u8; SCALAR_SER_BYTES]) -> Self {
        let mut multiples = [Self::IDENTITY; 1 << WINDOW_BITS];
        let mut multiple = Self::IDENTITY;
        for entry in multiples.iter_mut().skip(1) {
            multiple = multiple.add_point(self);
            *entry = multiple;
        }

        let mut out = Self::IDENTITY;
        for byte in scalar.iter().rev() {
            for window in [byte >> WINDOW_BITS, byte & ((1 << WINDOW_BITS) - 1)] {
                for _ in 0..WINDOW_BITS {
                    out = out.double();
                }
                let mut addend = Self::IDENTITY;
                for (index, entry) in (0u8..).zip(&multiples) {
                    addend.conditional_assign(entry, index.ct_eq(&window));
                }
                out = out.add_point(&addend);
            }
        }
        out
    }
}

impl Default for EdwardsPoint {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl Debug for EdwardsPoint {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("EdwardsPoint")
            .field(&self.compress())
            .finish()
    }
}

impl ConstantTimeEq for EdwardsPoint {
    fn ct_eq(&self, other: &Self) -> Choice {
        let x_matches = self.x.mul(&other.z).eq(&other.x.mul(&self.z));
        let y_matches = self.y.mul(&other.z).eq(&other.y.mul(&self.z));
        x_matches & y_matches
    }
}

impl ConditionallySelectable for EdwardsPoint {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: FieldElement::cond_sel(&a.x, &b.x, choice),
            y: FieldElement::cond_sel(&a.y, &b.y, choice),
            z: FieldElement::cond_sel(&a.z, &b.z, choice),
            t: FieldElement::cond_sel(&a.t, &b.t, choice),
        }
    }
}

impl PartialEq for EdwardsPoint {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for EdwardsPoint {}

impl Neg for EdwardsPoint {
    type Output = Self;

    fn neg(self) -> Self {
        self.negate()
    }
}

impl Neg for &EdwardsPoint {
    type Output = EdwardsPoint;

    fn neg(self) -> EdwardsPoint {
        self.negate()
    }
}

macro_rules! point_op {
    ($op:ident, $method:ident, $assign:ident, $assign_method:ident, $inner:ident) => {
        impl $op<&EdwardsPoint> for &EdwardsPoint {
            type Output = EdwardsPoint;

            fn $method(self, rhs: &EdwardsPoint) -> EdwardsPoint {
                self.$inner(rhs)
            }
        }

        impl $op<EdwardsPoint> for EdwardsPoint {
            type Output = EdwardsPoint;

            fn $method(self, rhs: EdwardsPoint) -> EdwardsPoint {
                self.$inner(&rhs)
            }
        }

        impl $op<&EdwardsPoint> for EdwardsPoint {
            type Output = EdwardsPoint;

            fn $method(self, rhs: &EdwardsPoint) -> EdwardsPoint {
                self.$inner(rhs)
            }
        }

        impl $op<EdwardsPoint> for &EdwardsPoint {
            type Output = EdwardsPoint;

            fn $method(self, rhs: EdwardsPoint) -> EdwardsPoint {
                self.$inner(&rhs)
            }
        }

        impl $assign<EdwardsPoint> for EdwardsPoint {
            fn $assign_method(&mut self, rhs: EdwardsPoint) {
                *self = self.$inner(&rhs);
            }
        }

        impl $assign<&EdwardsPoint> for EdwardsPoint {
            fn $assign_method(&mut self, rhs: &EdwardsPoint) {
                *self = self.$inner(rhs);
            }
        }
    };
}

point_op!(Add, add, AddAssign, add_assign, add_point);
point_op!(Sub, sub, SubAssign, sub_assign, sub_point);

impl Mul<&EdwardsScalar> for &EdwardsPoint {
    type Output = EdwardsPoint;

    /// Scalar multiplication: compute `rhs * self`.
    ///
    /// This is constant-time variable-base scalar multiplication.
    fn mul(self, rhs: &EdwardsScalar) -> EdwardsPoint {
        self.mul_bytes(&rhs.0.encode())
    }
}

impl Mul<EdwardsScalar> for EdwardsPoint {
    type Output = Self;

    fn mul(self, rhs: EdwardsScalar) -> Self {
        self.mul_bytes(&rhs.0.encode())
    }
}

impl Mul<&EdwardsScalar> for EdwardsPoint {
    type Output = Self;

    fn mul(self, rhs: &EdwardsScalar) -> Self {
        self.mul_bytes(&rhs.0.encode())
    }
}

impl Mul<EdwardsScalar> for &EdwardsPoint {
    type Output = EdwardsPoint;

    fn mul(self, rhs: EdwardsScalar) -> EdwardsPoint {
        self.mul_bytes(&rhs.0.encode())
    }
}

impl Mul<&EdwardsPoint> for &EdwardsScalar {
    type Output = EdwardsPoint;

    fn mul(self, rhs: &EdwardsPoint) -> EdwardsPoint {
        rhs.mul_bytes(&self.0.encode())
    }
}

impl Mul<EdwardsPoint> for EdwardsScalar {
    type Output = EdwardsPoint;

    fn mul(self, rhs: EdwardsPoint) -> EdwardsPoint {
        rhs.mul_bytes(&self.0.encode())
    }
}

impl MulAssign<EdwardsScalar> for EdwardsPoint {
    fn mul_assign(&mut self, rhs: EdwardsScalar) {
        *self = self.mul_bytes(&rhs.0.encode());
    }
}

impl MulAssign<&EdwardsScalar> for EdwardsPoint {
    fn mul_assign(&mut self, rhs: &EdwardsScalar) {
        *self = self.mul_bytes(&rhs.0.encode());
    }
}

impl Sum for EdwardsPoint {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::IDENTITY, |sum, point| sum + point)
    }
}

impl<'a> Sum<&'a Self> for EdwardsPoint {
    fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.fold(Self::IDENTITY, |sum, point| sum + point)
    }
}

impl From<AffinePoint> for EdwardsPoint {
    fn from(point: AffinePoint) -> Self {
        point.to_edwards()
    }
}

impl From<EdwardsPoint> for AffinePoint {
    fn from(point: EdwardsPoint) -> Self {
        point.to_affine()
    }
}

impl From<EdwardsPoint> for PointBytes {
    /// Compress an `EdwardsPoint` to a byte array.
    fn from(point: EdwardsPoint) -> Self {
        point.compress().0
    }
}

impl TryFrom<&PointBytes> for EdwardsPoint {
    type Error = DecodeError;

    /// Attempt to decompress to an `EdwardsPoint` in the prime-order subgroup.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if [`CompressedEdwardsY::decompress`] fails.
    fn try_from(bytes: &PointBytes) -> Result<Self, DecodeError> {
        let point = CompressedEdwardsY(*bytes).decompress();
        Option::<AffinePoint>::from(point)
            .map(|point| point.to_edwards())
            .ok_or(DecodeError)
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for EdwardsPoint {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
        self.t.zeroize();
        *self = Self::IDENTITY;
    }
}

/// An `AffinePoint` represents a point on Ed448-Goldilocks in affine coordinates `(x, y)`.
#[derive(Clone, Copy)]
pub struct AffinePoint {
    x: FieldElement,
    y: FieldElement,
}

impl AffinePoint {
    /// The Ed448 basepoint, the point `B` of [RFC 8032 §5.2][rfc8032-5.2], which generates
    /// the prime-order subgroup.
    ///
    /// [rfc8032-5.2]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2
    pub const GENERATOR: Self = Self {
        x: FieldElement::literal([
            0x0026_a82b_c70c_c05e,
            0x0080_e18b_0093_8e26,
            0x00f7_2ab6_6511_433b,
            0x00a3_d3a4_6412_ae1a,
            0x000f_1767_ea6d_e324,
            0x0036_da9e_1465_7047,
            0x00ed_221d_15a6_22bf,
            0x004f_1970_c66b_ed0d,
        ]),
        y: FieldElement::literal([
            0x0008_795b_f230_fa14,
            0x0013_2c4e_d7c8_ad98,
            0x001c_e67c_39c4_fdbd,
            0x0005_a0c2_d73a_d3ff,
            0x00a3_9840_8778_9c1e,
            0x00c7_624b_ea73_736c,
            0x0024_8876_2037_56c9,
            0x0069_3f46_716e_b6bc,
        ]),
    };

    /// The identity element, the point `(0, 1)`.
    pub const IDENTITY: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ONE,
    };

    /// Convert the `x`-coordinate to its canonical little-endian byte encoding.
    #[must_use]
    pub fn x(&self) -> [u8; 56] {
        self.x.serialize()
    }

    /// Convert the `y`-coordinate to its canonical little-endian byte encoding.
    #[must_use]
    pub fn y(&self) -> [u8; 56] {
        self.y.serialize()
    }

    /// Convert to an [`EdwardsPoint`] in extended coordinates.
    #[must_use]
    pub fn to_edwards(&self) -> EdwardsPoint {
        EdwardsPoint {
            x: self.x,
            y: self.y,
            z: FieldElement::ONE,
            t: self.x.mul(&self.y),
        }
    }

    /// Compress this point to [`CompressedEdwardsY`] format.
    #[must_use]
    pub fn compress(&self) -> CompressedEdwardsY {
        let y = self.y.serialize();
        let sign = self.x.lobit().unwrap_u8() << 7;
        CompressedEdwardsY(array::from_fn(|i| y.get(i).copied().unwrap_or(sign)))
    }
}

impl Default for AffinePoint {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl Debug for AffinePoint {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AffinePoint")
            .field(&self.compress())
            .finish()
    }
}

impl ConstantTimeEq for AffinePoint {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.x.eq(&other.x) & self.y.eq(&other.y)
    }
}

impl ConditionallySelectable for AffinePoint {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: FieldElement::cond_sel(&a.x, &b.x, choice),
            y: FieldElement::cond_sel(&a.y, &b.y, choice),
        }
    }
}

impl PartialEq for AffinePoint {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for AffinePoint {}

/// In "Edwards y" / "Ed448" format, the curve point `(x, y)` is determined by the
/// `y`-coordinate and the sign of `x`.
///
/// The first 56 bytes of a `CompressedEdwardsY` represent the `y`-coordinate in
/// little-endian order. The high bit of the 57th byte gives the sign of `x`, and the other
/// bits of that byte are zero. See [RFC 8032 §5.2.2][rfc8032-5.2.2].
///
/// [rfc8032-5.2.2]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2.2
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CompressedEdwardsY(pub PointBytes);

impl CompressedEdwardsY {
    /// The compressed form of the Ed448 basepoint.
    pub const GENERATOR: Self = Self([
        0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98, 0xad, 0xc8, 0xd7, 0x4e, 0x2c, 0x13, 0xbd,
        0xfd, 0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a, 0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c,
        0x78, 0x87, 0x40, 0x98, 0xa3, 0x6c, 0x73, 0x73, 0xea, 0x4b, 0x62, 0xc7, 0xc9, 0x56, 0x37,
        0x20, 0x76, 0x88, 0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69, 0x00,
    ]);

    /// The compressed form of the identity element.
    pub const IDENTITY: Self = {
        let mut bytes = [0; 57];
        bytes[0] = 1;
        Self(bytes)
    };

    /// Attempt to decompress to an [`AffinePoint`] according to
    /// [RFC 8032 §5.2.3][rfc8032-5.2.3].
    ///
    /// Returns `None` if the input does not encode a curve point, the encoded `y`-coordinate
    /// is not reduced modulo the field modulus, or the `x`-coordinate is zero and the sign
    /// bit is set.
    ///
    /// Accepts points with a nonzero torsion component. To accept only points of the
    /// prime-order subgroup, use [`Self::decompress`].
    ///
    /// [rfc8032-5.2.3]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2.3
    #[must_use]
    pub fn decompress_unchecked(&self) -> CtOption<AffinePoint> {
        let (y_bytes, last) = self
            .0
            .split_first_chunk::<56>()
            .map_or((&[0; 56], 0xff), |(y_bytes, rest)| {
                (y_bytes, rest.first().copied().unwrap_or(0xff))
            });
        let sign = Choice::from(last >> 7);
        let is_last_valid = (last & 0x7f).ct_eq(&0);

        FieldElement::deserialize(y_bytes).and_then(|y| {
            // x^2 = (y^2 - 1) / (d * y^2 - 1). The denominator is never zero, because d is not
            // a square.
            let yy = y.sqr();
            let u = yy.sub(&FieldElement::ONE);
            let v = yy.mulw::<EDWARDS_D>().sub(&FieldElement::ONE);
            let root = u.mul(&v).isr();
            let x = u.mul(&root.root);

            let is_x_zero = x.eq(&FieldElement::ZERO);
            let is_on_curve = root.is_square | u.eq(&FieldElement::ZERO);
            let x = x.cond_neg(x.lobit() ^ sign);

            CtOption::new(
                AffinePoint { x, y },
                is_last_valid & is_on_curve & !(is_x_zero & sign),
            )
        })
    }

    /// Attempt to decompress to an [`AffinePoint`] in the prime-order subgroup.
    ///
    /// Returns `None` if [`Self::decompress_unchecked`] fails, or if the point has a nonzero
    /// torsion component.
    #[must_use]
    pub fn decompress(&self) -> CtOption<AffinePoint> {
        self.decompress_unchecked()
            .and_then(|point| CtOption::new(point, point.to_edwards().is_torsion_free()))
    }

    /// View this `CompressedEdwardsY` as an array of bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &PointBytes {
        &self.0
    }

    /// Copy this `CompressedEdwardsY` to an array of bytes.
    #[must_use]
    pub fn to_bytes(&self) -> PointBytes {
        self.0
    }
}

impl Default for CompressedEdwardsY {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl ConstantTimeEq for CompressedEdwardsY {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl AsRef<PointBytes> for CompressedEdwardsY {
    fn as_ref(&self) -> &PointBytes {
        &self.0
    }
}

impl From<PointBytes> for CompressedEdwardsY {
    fn from(bytes: PointBytes) -> Self {
        Self(bytes)
    }
}

impl TryFrom<&[u8]> for CompressedEdwardsY {
    type Error = DecodeError;

    /// Construct a `CompressedEdwardsY` from a slice of bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if the input `bytes` slice does not have a length of 57.
    fn try_from(bytes: &[u8]) -> Result<Self, DecodeError> {
        PointBytes::try_from(bytes)
            .map(Self)
            .map_err(|_| DecodeError)
    }
}
