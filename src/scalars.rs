//! The scalars of Decaf448 and of Ed448, integers modulo the order of the prime-order subgroup.

#[cfg(feature = "ff")]
mod ff;

use core::{
    fmt::{self, Debug, Formatter},
    iter::{Product, Sum},
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

use crate::scalar::{SCALAR_SER_BYTES, Scalar};

/// A [`DecafScalar`] serialized as a byte array.
pub type DecafScalarBytes = [u8; 56];

/// The input of [`DecafScalar::from_bytes_mod_order_wide`], an 896-bit integer as a byte array.
pub type WideDecafScalarBytes = [u8; 112];

/// An [`EdwardsScalar`] serialized as a byte array.
pub type EdwardsScalarBytes = [u8; 57];

/// The input of [`EdwardsScalar::from_bytes_mod_order_wide`], a 912-bit integer as a byte array.
pub type WideEdwardsScalarBytes = [u8; 114];

macro_rules! scalar_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy)]
        pub struct $name(pub(crate) Scalar);

        impl $name {
            /// The scalar `0`.
            pub const ZERO: Self = Self(Scalar::ZERO);

            /// The scalar `1`.
            pub const ONE: Self = Self(Scalar::ONE);

            /// Construct a scalar by reducing a little-endian integer of any length modulo the
            /// group order `l`.
            #[must_use]
            pub fn from_bytes_mod_order_slice(bytes: &[u8]) -> Self {
                Self(Scalar::decode_long(bytes))
            }

            /// Compute the multiplicative inverse of this scalar.
            ///
            /// # Returns
            ///
            /// * `Some(s)`, where `s` is the inverse of `self`, if `self` is nonzero.
            /// * `None` if `self` is zero.
            #[must_use]
            pub fn invert(&self) -> CtOption<Self> {
                self.0.invert().map(Self)
            }

            /// Halve this scalar: compute `self / 2` modulo the group order `l`.
            #[must_use]
            pub fn div_by_2(&self) -> Self {
                Self(self.0.halve())
            }

            /// Add this scalar to itself.
            #[must_use]
            pub fn double(&self) -> Self {
                Self(self.0.add(&self.0))
            }

            /// Compute the square of this scalar.
            #[must_use]
            pub fn square(&self) -> Self {
                Self(self.0.mul(&self.0))
            }

            /// Return whether this scalar is zero.
            #[must_use]
            pub fn is_zero(&self) -> Choice {
                self.0.eq(&Scalar::ZERO)
            }

            /// Return a scalar chosen at random using a user-provided RNG.
            ///
            /// # Inputs
            ///
            /// * `rng`: any RNG which implements the `CryptoRng` interface.
            ///
            /// # Returns
            ///
            /// A random scalar. The distribution is uniform up to a bias below `2^-446`.
            ///
            /// # Trait function of the same name
            ///
            /// With the `ff` feature this type also implements `Field::random`, which takes
            /// any `Rng` and draws a different number of bytes. A plain call selects this
            /// function. Name the trait, as in `<Self as Field>::random(rng)`, to get the
            /// other one.
            #[cfg(feature = "rand_core")]
            pub fn random<R: rand_core::CryptoRng + ?Sized>(rng: &mut R) -> Self {
                let mut bytes = [0; 2 * SCALAR_SER_BYTES];
                rng.fill_bytes(&mut bytes);
                let scalar = Self(Scalar::decode_long(&bytes));
                crate::point::decaf_bzero!(bytes);
                scalar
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
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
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
    /// The `DecafScalar` struct holds an integer modulo the group order `l`, encoded in 56
    /// bytes as [RFC 9496 §5.4][rfc9496-5.4] specifies.
    ///
    /// Both the Decaf448 group and the Ed448 basepoint have prime order
    /// `l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885`.
    ///
    /// All arithmetic on scalars is done modulo `l`, in constant time.
    ///
    /// [rfc9496-5.4]: https://www.rfc-editor.org/rfc/rfc9496#section-5.4
    DecafScalar
);

scalar_type!(
    /// The `EdwardsScalar` struct holds an integer modulo the group order `l`, encoded in 57
    /// bytes as [RFC 8032 §5.2][rfc8032-5.2] does.
    ///
    /// Both the Decaf448 group and the Ed448 basepoint have prime order
    /// `l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885`.
    ///
    /// All arithmetic on scalars is done modulo `l`, in constant time. An `EdwardsScalar`
    /// differs from a [`DecafScalar`] only in the length of its encoding.
    ///
    /// [rfc8032-5.2]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2
    EdwardsScalar
);

impl DecafScalar {
    /// Construct a `DecafScalar` by reducing a 448-bit little-endian integer modulo the
    /// group order `l`.
    #[must_use]
    pub fn from_bytes_mod_order(bytes: &DecafScalarBytes) -> Self {
        Self(Scalar::decode_reduce(bytes))
    }

    /// Construct a `DecafScalar` by reducing an 896-bit little-endian integer modulo the
    /// group order `l`.
    #[must_use]
    pub fn from_bytes_mod_order_wide(bytes: &WideDecafScalarBytes) -> Self {
        Self(Scalar::decode_long(bytes))
    }

    /// Attempt to construct a `DecafScalar` from a canonical byte representation.
    ///
    /// # Returns
    ///
    /// * `Some(s)`, where `s` is the `DecafScalar` corresponding to `bytes`, if `bytes` is a
    ///   canonical byte representation modulo the group order `l`.
    /// * `None` if `bytes` is not a canonical byte representation.
    #[must_use]
    pub fn from_canonical_bytes(bytes: &DecafScalarBytes) -> CtOption<Self> {
        Scalar::decode(bytes).map(Self)
    }

    /// Convert this `DecafScalar` to its little-endian byte encoding.
    #[must_use]
    pub fn to_bytes(&self) -> DecafScalarBytes {
        self.encode()
    }
}

impl EdwardsScalar {
    /// Construct an `EdwardsScalar` by reducing a 456-bit little-endian integer modulo the
    /// group order `l`.
    #[must_use]
    pub fn from_bytes_mod_order(bytes: &EdwardsScalarBytes) -> Self {
        Self(Scalar::decode_long(bytes))
    }

    /// Construct an `EdwardsScalar` by reducing a 912-bit little-endian integer modulo the
    /// group order `l`.
    #[must_use]
    pub fn from_bytes_mod_order_wide(bytes: &WideEdwardsScalarBytes) -> Self {
        Self(Scalar::decode_long(bytes))
    }

    /// Attempt to construct an `EdwardsScalar` from a canonical byte representation.
    ///
    /// # Returns
    ///
    /// * `Some(s)`, where `s` is the `EdwardsScalar` corresponding to `bytes`, if `bytes` is
    ///   a canonical byte representation modulo the group order `l`.
    /// * `None` if `bytes` is not a canonical byte representation.
    #[must_use]
    pub fn from_canonical_bytes(bytes: &EdwardsScalarBytes) -> CtOption<Self> {
        let (low, top) = bytes.split_first_chunk::<56>().unwrap_or((&[0; 56], &[]));
        let is_top_zero = top.iter().fold(0, |acc, byte| acc | byte).ct_eq(&0);
        Scalar::decode(low).and_then(|scalar| CtOption::new(Self(scalar), is_top_zero))
    }

    /// Convert this `EdwardsScalar` to the 57-byte little-endian encoding of RFC 8032, whose
    /// last byte is zero.
    #[must_use]
    pub fn to_bytes_rfc_8032(&self) -> EdwardsScalarBytes {
        let mut bytes = [0; 57];
        let (low, _) = bytes.split_at_mut(SCALAR_SER_BYTES);
        low.copy_from_slice(&self.encode());
        bytes
    }
}

impl From<DecafScalar> for EdwardsScalar {
    /// Convert a `DecafScalar` to the `EdwardsScalar` with the same value.
    fn from(scalar: DecafScalar) -> Self {
        Self(scalar.0)
    }
}

impl From<EdwardsScalar> for DecafScalar {
    /// Convert an `EdwardsScalar` to the `DecafScalar` with the same value.
    fn from(scalar: EdwardsScalar) -> Self {
        Self(scalar.0)
    }
}
