#![no_std]
#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]

mod decaf;
mod eddsa;
mod edwards;
mod elligator;
mod field;
#[cfg(feature = "hazmat")]
#[doc(hidden)]
pub mod hazmat;
mod point;
#[cfg(feature = "ff")]
mod repr;
mod scalar;
mod scalars;
mod sign;
pub mod x448;

pub use decaf::{CompressedDecaf, DecafPoint, DecafPointBytes, DecodeError};
pub use eddsa::SignatureError;
pub use edwards::{
    AffinePoint, CompressedEdwardsY, EdwardsPoint, MontgomeryPoint, subgroup::EdwardsSubgroupPoint,
};
#[cfg(feature = "ff")]
pub use ff;
#[cfg(feature = "group")]
pub use group;
#[cfg(feature = "pkcs8")]
pub use pkcs8;
#[cfg(feature = "ff")]
pub use repr::ByteRepr;
pub use scalars::{
    DecafScalar, DecafScalarBytes, EdwardsScalar, WideDecafScalarBytes, WideEdwardsScalarBytes,
};
pub use shake;
#[cfg(feature = "pkcs8")]
pub use sign::pkcs8::{ED448_ALGORITHM_ID, ED448_ALGORITHM_OID};
pub use sign::{
    EdwardsScalarBytes, PointBytes, SecretKey, Signature, SignatureBytes, SigningKey, VerifyingKey,
};
#[cfg(feature = "signature")]
pub use signature;
