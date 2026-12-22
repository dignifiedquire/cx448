//! The Montgomery form of Curve448, as specified in [RFC 7748][rfc7748].
//!
//! The [`MontgomeryPoint`] struct contains the affine `u`-coordinate of a point. The
//! `u`-coordinate alone does not retain sign information.
//!
//! # Scalar Multiplication
//!
//! Scalar multiplication on the `u`-coordinate is the X448 function, which the
//! [`x448`](crate::x448) module provides.
//!
//! # Edwards Conversion
//!
//! The map from Ed448-Goldilocks to the Montgomery `u`-coordinate is provided by
//! [`EdwardsPoint::to_montgomery`](crate::EdwardsPoint::to_montgomery).
//!
//! [rfc7748]: https://www.rfc-editor.org/rfc/rfc7748

use subtle::{Choice, ConstantTimeEq};

use crate::x448::X448_BASEPOINT_BYTES;

/// Holds the `u`-coordinate of a point on the Montgomery form of Curve448, in little-endian
/// order.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct MontgomeryPoint(pub [u8; 56]);

impl MontgomeryPoint {
    /// The X448 basepoint, `u = 5`, as specified in [RFC 7748 §4.2][rfc7748-4.2].
    ///
    /// [rfc7748-4.2]: https://www.rfc-editor.org/rfc/rfc7748#section-4.2
    pub const GENERATOR: Self = Self(X448_BASEPOINT_BYTES);

    /// View this `MontgomeryPoint` as an array of bytes.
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
