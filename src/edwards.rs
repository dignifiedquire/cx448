//! The points of Ed448-Goldilocks, the curve `x^2 + y^2 = 1 - 39081 * x^2 * y^2` of RFC 8032.

#[cfg(feature = "group")]
mod group;
pub(crate) mod subgroup;
#[cfg(test)]
mod tests;

use core::{
    array,
    fmt::{self, Debug, Formatter},
    iter::Sum,
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

use crate::{
    DecodeError, EdwardsScalar, PointBytes,
    field::FieldElement,
    scalar::{SCALAR_SER_BYTES, Scalar},
    x448::X448_BASEPOINT_BYTES,
};

/// The coefficient `d` of the curve, RFC 8032, section 5.2.
const EDWARDS_D: i32 = -39081;

/// The bits of a digit of the scalar multiplication, `k` of Algorithm 14.82 in the Handbook of
/// Applied Cryptography.
///
/// By Table 14.16 of the handbook a multiplication costs `2^k - 2 + 448 / k` additions: 126 for
/// `k = 4` and 120 for `k = 5`, the minimum. Two digits of four bits fill a byte.
const WINDOW_BITS: usize = 4;

/// A point of the curve, in the extended coordinates of Hisil, Wong, Carter and Dawson.
///
/// The point is `(x / z, y / z)`, and `t = x * y / z`. The group has order `4 * l` for the
/// prime `l`, and the operations are correct on all of it.
///
/// Two values are equal if they are the same point, whatever their coordinates.
#[derive(Clone, Copy)]
pub struct EdwardsPoint {
    x: FieldElement,
    y: FieldElement,
    z: FieldElement,
    t: FieldElement,
}

impl EdwardsPoint {
    /// The generator of the subgroup of order `l`, the point `B` of RFC 8032.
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

    /// The identity, `(0, 1)`.
    pub const IDENTITY: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ONE,
        z: FieldElement::ONE,
        t: FieldElement::ZERO,
    };

    /// Returns whether `self` is the identity.
    #[must_use]
    pub fn is_identity(&self) -> Choice {
        self.ct_eq(&Self::IDENTITY)
    }

    /// Returns `self + self`.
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

    /// Returns whether `self` is in the subgroup of order `l`.
    #[must_use]
    pub fn is_torsion_free(&self) -> Choice {
        let order_minus_one = Scalar::ZERO.sub(&Scalar::ONE).encode();
        self.mul_bytes(&order_minus_one)
            .add_point(self)
            .is_identity()
    }

    /// Returns the point in affine coordinates.
    #[must_use]
    pub fn to_affine(&self) -> AffinePoint {
        let z_inverse = self.z.invert();
        AffinePoint {
            x: self.x.mul(&z_inverse),
            y: self.y.mul(&z_inverse),
        }
    }

    /// Returns the encoding of `self`, as in RFC 8032, section 5.2.2.
    #[must_use]
    pub fn compress(&self) -> CompressedEdwardsY {
        self.to_affine().compress()
    }

    /// Returns the u-coordinate of the image of `self` on Curve448, under the isogeny of
    /// RFC 7748, section 4.2.
    ///
    /// A point with `x = 0` maps to zero.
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

    /// Returns `self` times the integer `rhs`, which is below `l`.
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
    fn from(point: EdwardsPoint) -> Self {
        point.compress().0
    }
}

impl TryFrom<&PointBytes> for EdwardsPoint {
    type Error = DecodeError;

    /// Returns the point of the subgroup of order `l` that `bytes` encode.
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

/// A point of the curve as `(x, y)`.
#[derive(Clone, Copy)]
pub struct AffinePoint {
    x: FieldElement,
    y: FieldElement,
}

impl AffinePoint {
    /// The generator of the subgroup of order `l`, the point `B` of RFC 8032.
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

    /// The identity, `(0, 1)`.
    pub const IDENTITY: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ONE,
    };

    /// Returns the canonical bytes of `x`, in little-endian order.
    #[must_use]
    pub fn x(&self) -> [u8; 56] {
        self.x.serialize()
    }

    /// Returns the canonical bytes of `y`, in little-endian order.
    #[must_use]
    pub fn y(&self) -> [u8; 56] {
        self.y.serialize()
    }

    /// Returns the point in extended coordinates.
    #[must_use]
    pub fn to_edwards(&self) -> EdwardsPoint {
        EdwardsPoint {
            x: self.x,
            y: self.y,
            z: FieldElement::ONE,
            t: self.x.mul(&self.y),
        }
    }

    /// Returns the encoding of `self`, as in RFC 8032, section 5.2.2.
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

/// The 57 bytes that encode a point: `y` in little-endian order, and the low bit of `x` in
/// the top bit of the last byte.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CompressedEdwardsY(pub PointBytes);

impl CompressedEdwardsY {
    /// The encoding of the generator.
    pub const GENERATOR: Self = Self([
        0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98, 0xad, 0xc8, 0xd7, 0x4e, 0x2c, 0x13, 0xbd,
        0xfd, 0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a, 0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c,
        0x78, 0x87, 0x40, 0x98, 0xa3, 0x6c, 0x73, 0x73, 0xea, 0x4b, 0x62, 0xc7, 0xc9, 0x56, 0x37,
        0x20, 0x76, 0x88, 0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69, 0x00,
    ]);

    /// The encoding of the identity.
    pub const IDENTITY: Self = {
        let mut bytes = [0; 57];
        bytes[0] = 1;
        Self(bytes)
    };

    /// Returns the point that the bytes encode, as in RFC 8032, section 5.2.3.
    ///
    /// The point may lie outside the subgroup of order `l`.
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

    /// Returns the point of the subgroup of order `l` that the bytes encode.
    #[must_use]
    pub fn decompress(&self) -> CtOption<AffinePoint> {
        self.decompress_unchecked()
            .and_then(|point| CtOption::new(point, point.to_edwards().is_torsion_free()))
    }

    /// Returns the bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &PointBytes {
        &self.0
    }

    /// Returns a copy of the bytes.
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

    fn try_from(bytes: &[u8]) -> Result<Self, DecodeError> {
        PointBytes::try_from(bytes)
            .map(Self)
            .map_err(|_| DecodeError)
    }
}

/// The u-coordinate of a point of Curve448, in little-endian order.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct MontgomeryPoint(pub [u8; 56]);

impl MontgomeryPoint {
    /// The base point of RFC 7748, `u = 5`.
    pub const GENERATOR: Self = Self(X448_BASEPOINT_BYTES);

    /// Returns the bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 56] {
        &self.0
    }
}

impl ConstantTimeEq for MontgomeryPoint {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}
