//! The Montgomery form of Curve448, the curve of X448 in RFC 7748.

use subtle::{Choice, ConstantTimeEq};

use crate::x448::X448_BASEPOINT_BYTES;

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
