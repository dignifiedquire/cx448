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
            #[cfg_attr(not(test), expect(dead_code, reason = "the group types are not public yet"))]
            mod $name;
        )*
    };
}

hazmat_mod!(eddsa, elligator, field, point, scalar);

mod sign;
pub mod x448;

pub use shake;
pub use sign::{
    EdwardsScalarBytes, PointBytes, SecretKey, Signature, SignatureBytes, SigningError, SigningKey,
    VerifyingKey,
};
