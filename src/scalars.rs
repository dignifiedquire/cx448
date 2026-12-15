//! The scalars of Decaf448 and of Ed448, integers modulo the order of the prime-order subgroup.

use core::{
    fmt::{self, Debug, Formatter},
    iter::{Product, Sum},
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

use crate::scalar::{SCALAR_SER_BYTES, Scalar};

/// The bytes of a Decaf448 scalar.
pub type DecafScalarBytes = [u8; 56];

/// Twice the bytes of a Decaf448 scalar.
pub type WideDecafScalarBytes = [u8; 112];

/// Twice the bytes of an Ed448 scalar.
pub type WideEdwardsScalarBytes = [u8; 114];

macro_rules! scalar_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy)]
        pub struct $name(pub(crate) Scalar);

        impl $name {
            /// The additive identity.
            pub const ZERO: Self = Self(Scalar::ZERO);

            /// The multiplicative identity.
            pub const ONE: Self = Self(Scalar::ONE);

            /// Returns the scalar with the given little-endian bytes of any length, reduced.
            #[must_use]
            pub fn from_bytes_mod_order_slice(bytes: &[u8]) -> Self {
                Self(Scalar::decode_long(bytes))
            }

            /// Returns `1 / self`, or none for zero.
            #[must_use]
            pub fn invert(&self) -> CtOption<Self> {
                let (inverse, is_nonzero) = self.0.invert();
                CtOption::new(Self(inverse), is_nonzero)
            }

            /// Returns `self / 2`.
            #[must_use]
            pub fn halve(&self) -> Self {
                Self(self.0.halve())
            }

            /// Returns `self + self`.
            #[must_use]
            pub fn double(&self) -> Self {
                Self(self.0.add(&self.0))
            }

            /// Returns `self * self`.
            #[must_use]
            pub fn square(&self) -> Self {
                Self(self.0.mul(&self.0))
            }

            /// Returns whether `self` is zero.
            #[must_use]
            pub fn is_zero(&self) -> Choice {
                self.0.eq(&Scalar::ZERO)
            }

            /// Returns a scalar drawn from `rng`, uniform up to a bias below `2^-446`.
            #[cfg(feature = "rand_core")]
            pub fn random<R: rand_core::CryptoRng + ?Sized>(rng: &mut R) -> Self {
                let mut bytes = [0; 2 * SCALAR_SER_BYTES];
                rng.fill_bytes(&mut bytes);
                Self(Scalar::decode_long(&bytes))
            }

            /// Returns the 56 little-endian bytes of the reduced integer.
            fn encode(&self) -> [u8; SCALAR_SER_BYTES] {
                self.0.encode()
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::ZERO
            }
        }

        impl Debug for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "(0x"))?;
                for byte in self.encode().iter().rev() {
                    write!(f, "{byte:02x}")?;
                }
                write!(f, ")")
            }
        }

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, other: &Self) -> Choice {
                self.0.eq(&other.0)
            }
        }

        impl ConditionallySelectable for $name {
            fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
                Self(Scalar::cond_sel(&a.0, &b.0, choice))
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.ct_eq(other).into()
            }
        }

        impl Eq for $name {}

        impl From<u8> for $name {
            fn from(value: u8) -> Self {
                Self(Scalar::set_unsigned(u64::from(value)))
            }
        }

        impl From<u16> for $name {
            fn from(value: u16) -> Self {
                Self(Scalar::set_unsigned(u64::from(value)))
            }
        }

        impl From<u32> for $name {
            fn from(value: u32) -> Self {
                Self(Scalar::set_unsigned(u64::from(value)))
            }
        }

        impl From<u64> for $name {
            fn from(value: u64) -> Self {
                Self(Scalar::set_unsigned(value))
            }
        }

        impl Neg for $name {
            type Output = Self;

            fn neg(self) -> Self {
                Self(Scalar::ZERO.sub(&self.0))
            }
        }

        impl Neg for &$name {
            type Output = $name;

            fn neg(self) -> $name {
                $name(Scalar::ZERO.sub(&self.0))
            }
        }

        scalar_type!(@op $name, Add, add, AddAssign, add_assign, add);
        scalar_type!(@op $name, Sub, sub, SubAssign, sub_assign, sub);
        scalar_type!(@op $name, Mul, mul, MulAssign, mul_assign, mul);

        impl Sum for $name {
            fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
                iter.fold(Self::ZERO, |sum, x| sum + x)
            }
        }

        impl<'a> Sum<&'a $name> for $name {
            fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
                iter.fold(Self::ZERO, |sum, x| sum + x)
            }
        }

        impl Product for $name {
            fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
                iter.fold(Self::ONE, |product, x| product * x)
            }
        }

        impl<'a> Product<&'a $name> for $name {
            fn product<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
                iter.fold(Self::ONE, |product, x| product * x)
            }
        }

        #[cfg(feature = "zeroize")]
        impl zeroize::Zeroize for $name {
            fn zeroize(&mut self) {
                self.0.zeroize();
            }
        }
    };
    (@op $name:ident, $op:ident, $method:ident, $assign:ident, $assign_method:ident, $inner:ident) => {
        impl $op<&$name> for &$name {
            type Output = $name;

            fn $method(self, rhs: &$name) -> $name {
                $name(self.0.$inner(&rhs.0))
            }
        }

        impl $op<$name> for $name {
            type Output = $name;

            fn $method(self, rhs: $name) -> $name {
                $name(self.0.$inner(&rhs.0))
            }
        }

        impl $op<&$name> for $name {
            type Output = $name;

            fn $method(self, rhs: &$name) -> $name {
                $name(self.0.$inner(&rhs.0))
            }
        }

        impl $op<$name> for &$name {
            type Output = $name;

            fn $method(self, rhs: $name) -> $name {
                $name(self.0.$inner(&rhs.0))
            }
        }

        impl $assign<$name> for $name {
            fn $assign_method(&mut self, rhs: $name) {
                self.0 = self.0.$inner(&rhs.0);
            }
        }

        impl $assign<&$name> for $name {
            fn $assign_method(&mut self, rhs: &$name) {
                self.0 = self.0.$inner(&rhs.0);
            }
        }
    };
}

scalar_type!(
    /// A scalar of the Decaf448 group, encoded in 56 bytes.
    DecafScalar
);

scalar_type!(
    /// A scalar of Ed448, encoded in 57 bytes as RFC 8032 does.
    EdwardsScalar
);

impl DecafScalar {
    /// Returns the scalar with the given little-endian bytes, reduced.
    #[must_use]
    pub fn from_bytes_mod_order(bytes: &DecafScalarBytes) -> Self {
        Self(Scalar::decode(bytes).0)
    }

    /// Returns the scalar with the given little-endian bytes, reduced.
    #[must_use]
    pub fn from_bytes_mod_order_wide(bytes: &WideDecafScalarBytes) -> Self {
        Self(Scalar::decode_long(bytes))
    }

    /// Returns the scalar with the given little-endian bytes, or none if they are not below
    /// the group order.
    #[must_use]
    pub fn from_canonical_bytes(bytes: &DecafScalarBytes) -> CtOption<Self> {
        let (scalar, is_canonical) = Scalar::decode(bytes);
        CtOption::new(Self(scalar), is_canonical)
    }

    /// Returns the little-endian bytes of the scalar.
    #[must_use]
    pub fn to_bytes(&self) -> DecafScalarBytes {
        self.encode()
    }
}

impl EdwardsScalar {
    /// Returns the scalar with the given little-endian bytes, reduced.
    #[must_use]
    pub fn from_bytes_mod_order(bytes: &crate::EdwardsScalarBytes) -> Self {
        Self(Scalar::decode_long(bytes))
    }

    /// Returns the scalar with the given little-endian bytes, reduced.
    #[must_use]
    pub fn from_bytes_mod_order_wide(bytes: &WideEdwardsScalarBytes) -> Self {
        Self(Scalar::decode_long(bytes))
    }

    /// Returns the scalar with the given little-endian bytes, or none if they are not below
    /// the group order.
    #[must_use]
    pub fn from_canonical_bytes(bytes: &crate::EdwardsScalarBytes) -> CtOption<Self> {
        let (low, top) = bytes.split_first_chunk::<56>().unwrap_or((&[0; 56], &[]));
        let (scalar, is_canonical) = Scalar::decode(low);
        let is_top_zero = top.iter().fold(0, |acc, byte| acc | byte).ct_eq(&0);
        CtOption::new(Self(scalar), is_canonical & is_top_zero)
    }

    /// Returns the little-endian bytes of the scalar, with a last byte of zero as in RFC 8032.
    #[must_use]
    pub fn to_bytes_rfc_8032(&self) -> crate::EdwardsScalarBytes {
        let mut bytes = [0; 57];
        let (low, _) = bytes.split_at_mut(SCALAR_SER_BYTES);
        low.copy_from_slice(&self.encode());
        bytes
    }
}

impl From<DecafScalar> for EdwardsScalar {
    fn from(scalar: DecafScalar) -> Self {
        Self(scalar.0)
    }
}

impl From<EdwardsScalar> for DecafScalar {
    fn from(scalar: EdwardsScalar) -> Self {
        Self(scalar.0)
    }
}
