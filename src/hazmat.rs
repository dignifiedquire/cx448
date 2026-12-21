//! The internal functions, named as in libdecaf, without any stability guarantee.

/// Ed448 signatures of RFC 8032.
pub mod eddsa {
    pub use crate::eddsa::*;
}

/// The Elligator 2 map onto the Decaf448 group and its inverse.
pub mod elligator {
    pub use crate::elligator::*;
}

/// The field of integers modulo `p = 2^448 - 2^224 - 1`.
pub mod field {
    pub use crate::field::*;
}

/// Points of the curve that is 2-isogenous to Ed448-Goldilocks, and the Decaf448 group on it.
pub mod point {
    pub use crate::point::*;
}

/// Scalars modulo the order of the prime-order subgroup.
pub mod scalar {
    pub use crate::scalar::*;
}
