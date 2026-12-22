#![no_std]
#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]

pub mod decaf;
pub mod ed448;
mod eddsa;
pub mod edwards;
mod elligator;
mod field;
#[cfg(feature = "hazmat")]
#[doc(hidden)]
pub mod hazmat;
pub mod montgomery;
mod point;
#[cfg(feature = "ff")]
mod repr;
mod scalar;
mod scalars;
pub mod x448;

#[cfg(feature = "rand_core")]
pub use crypto_common::Generate;
pub use decaf::{DecafPoint, DecodeError};
pub use ed448::{Signature, SignatureError, SigningKey, VerifyingKey};
pub use edwards::EdwardsPoint;
#[cfg(feature = "ff")]
pub use ff;
#[cfg(feature = "group")]
pub use group;
pub use montgomery::MontgomeryPoint;
#[cfg(feature = "pkcs8")]
pub use pkcs8;
#[cfg(feature = "ff")]
pub use repr::ByteRepr;
pub use shake;
#[cfg(feature = "signature")]
pub use signature;
