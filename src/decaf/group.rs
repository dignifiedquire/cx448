//! The traits of the `group` crate for Decaf448, a group of prime order.

use group::{Group, GroupEncoding, prime::PrimeGroup};
use rand_core::TryRng;
use subtle::{Choice, CtOption};

use super::{CompressedDecaf, DecafPoint};
use crate::{ByteRepr, scalars::DecafScalar};

impl Group for DecafPoint {
    type Scalar = DecafScalar;

    fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let mut bytes = [0; 112];
        loop {
            rng.try_fill_bytes(&mut bytes)?;
            let point = Self::from_uniform_bytes(&bytes);
            if !bool::from(point.is_identity()) {
                crate::point::decaf_bzero!(bytes);
                return Ok(point);
            }
        }
    }

    fn identity() -> Self {
        Self::IDENTITY
    }

    fn generator() -> Self {
        Self::GENERATOR
    }

    fn is_identity(&self) -> Choice {
        Self::is_identity(self)
    }

    fn double(&self) -> Self {
        Self::double(self)
    }

    fn mul_by_generator(scalar: &DecafScalar) -> Self {
        Self::mul_by_generator(scalar)
    }
}

impl GroupEncoding for DecafPoint {
    type Repr = ByteRepr<56>;

    fn from_bytes(bytes: &Self::Repr) -> CtOption<Self> {
        CompressedDecaf(bytes.0).decompress()
    }

    fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
        Self::from_bytes(bytes)
    }

    fn to_bytes(&self) -> Self::Repr {
        ByteRepr(self.compress().0)
    }
}

impl PrimeGroup for DecafPoint {}
