#![no_std]
#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

/// Declares a module that only the `hazmat` feature makes public.
macro_rules! hazmat_mod {
    ($($name:ident),*) => {
        $(
            #[cfg(feature = "hazmat")]
            #[doc(hidden)]
            #[allow(
                clippy::must_use_candidate,
                clippy::return_self_not_must_use,
                reason = "the functions keep the shape of libdecaf"
            )]
            pub mod $name;
            #[cfg(not(feature = "hazmat"))]
            #[cfg_attr(not(test), allow(dead_code, reason = "the public types do not use every function"))]
            #[allow(unreachable_pub, reason = "the items are public under the hazmat feature")]
            mod $name;
        )*
    };
}

hazmat_mod!(eddsa, elligator, field, point, scalar);

mod decaf;
mod edwards;
#[cfg(feature = "ff")]
mod repr;
mod scalars;
mod sign;
pub mod x448;

pub use decaf::{CompressedDecaf, DecafPoint, DecafPointBytes, DecodeError};
pub use edwards::subgroup::EdwardsSubgroupPoint;
pub use edwards::{AffinePoint, CompressedEdwardsY, EdwardsPoint, MontgomeryPoint};
pub use scalars::{
    DecafScalar, DecafScalarBytes, EdwardsScalar, WideDecafScalarBytes, WideEdwardsScalarBytes,
};

pub use eddsa::SigningError;
#[cfg(feature = "ff")]
pub use ff;
#[cfg(feature = "group")]
pub use group;
#[cfg(feature = "pkcs8")]
pub use pkcs8;
#[cfg(feature = "ff")]
pub use repr::ByteRepr;
pub use shake;
#[cfg(feature = "pkcs8")]
pub use sign::pkcs8::{ED448_ALGORITHM_ID, ED448_ALGORITHM_OID};
pub use sign::{
    EdwardsScalarBytes, PointBytes, SecretKey, Signature, SignatureBytes, SigningKey, VerifyingKey,
};
#[cfg(feature = "signature")]
pub use signature;
