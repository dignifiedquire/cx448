//! The traits of the `ff` crate for the scalars, the integers modulo the prime `l`.

use ff::{Field, PrimeField, helpers::sqrt_ratio_generic};
use rand_core::TryRng;
use subtle::{Choice, ConstantTimeEq, CtOption};

use super::{DecafScalar, EdwardsScalar};
use crate::{ByteRepr, scalar::Scalar};

/// `1 / 2`, which is `(l + 1) / 2`.
const TWO_INV: Scalar = Scalar::literal([
    0x91bc_6149_55ac_227a,
    0x10b6_6139_46e2_c7aa,
    0xe227_6da4_d76b_1b48,
    0xffff_ffff_be65_11f4,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x1fff_ffff_ffff_ffff,
]);

/// `-1`, the only element of order two.
const MINUS_ONE: Scalar = Scalar::literal([
    0x2378_c292_ab58_44f2,
    0x216c_c272_8dc5_8f55,
    0xc44e_db49_aed6_3690,
    0xffff_ffff_7cca_23e9,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x3fff_ffff_ffff_ffff,
]);

/// `(l + 1) / 4`. Since `l = 3 mod 4`, a square `x` has the root `x^((l + 1) / 4)`, the method
/// RFC 8032, section 5.2.3, uses modulo `p`.
const SQRT_EXPONENT: [u64; 7] = [
    0x48de_30a4_aad6_113d,
    0x085b_309c_a371_63d5,
    0x7113_b6d2_6bb5_8da4,
    0xffff_ffff_df32_88fa,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x0fff_ffff_ffff_ffff,
];

macro_rules! prime_field {
    ($name:ident, $bytes:literal, $to_repr:ident) => {
        impl Field for $name {
            const ZERO: Self = Self(Scalar::ZERO);
            const ONE: Self = Self(Scalar::ONE);

            fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
                let mut bytes = [0; 2 * $bytes];
                rng.try_fill_bytes(&mut bytes)?;
                let scalar = Self::from_bytes_mod_order_slice(&bytes);
                #[cfg(feature = "zeroize")]
                zeroize::Zeroize::zeroize(&mut bytes);
                Ok(scalar)
            }

            fn square(&self) -> Self {
                Self::square(self)
            }

            fn double(&self) -> Self {
                Self::double(self)
            }

            fn invert(&self) -> CtOption<Self> {
                Self::invert(self)
            }

            fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
                sqrt_ratio_generic(num, div)
            }

            fn sqrt(&self) -> CtOption<Self> {
                let root = self.pow(SQRT_EXPONENT);
                CtOption::new(root, root.square().ct_eq(self))
            }
        }

        impl PrimeField for $name {
            type Repr = ByteRepr<$bytes>;

            fn from_repr(repr: Self::Repr) -> CtOption<Self> {
                Self::from_canonical_bytes(&repr.0)
            }

            fn to_repr(&self) -> Self::Repr {
                ByteRepr(self.$to_repr())
            }

            fn is_odd(&self) -> Choice {
                Choice::from(self.0.encode().first().copied().unwrap_or(0) & 1)
            }

            const MODULUS: &'static str = "0x3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3";
            const NUM_BITS: u32 = 446;
            const CAPACITY: u32 = 445;
            const TWO_INV: Self = Self(TWO_INV);
            // SafeCurves (safecurves.cr.yp.to/proof) publishes the prime factors of l - 1. 7 has
            // none of the orders (l - 1) / q, so it generates the multiplicative group.
            const MULTIPLICATIVE_GENERATOR: Self = Self(Scalar::literal([7, 0, 0, 0, 0, 0, 0]));
            const S: u32 = 1;
            const ROOT_OF_UNITY: Self = Self(MINUS_ONE);
            const ROOT_OF_UNITY_INV: Self = Self(MINUS_ONE);
            const DELTA: Self = Self(Scalar::literal([49, 0, 0, 0, 0, 0, 0]));
        }
    };
}

prime_field!(DecafScalar, 56, to_bytes);
prime_field!(EdwardsScalar, 57, to_bytes_rfc_8032);
