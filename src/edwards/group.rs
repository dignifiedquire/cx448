//! The traits of the `group` crate for the subgroup of prime order of Ed448-Goldilocks.
//!
//! [`EdwardsPoint`](super::EdwardsPoint) has no such traits. The curve has order `4 * l`, and
//! the scalars are integers modulo `l`, so `(p * a) * b` and `p * (a * b)` differ for a point
//! `p` outside the subgroup.

use ff::Field;
use group::{Group, GroupEncoding, prime::PrimeGroup};
use rand_core::TryRng;
use subtle::{Choice, CtOption};

use super::{CompressedEdwardsY, subgroup::EdwardsSubgroupPoint};
use crate::{ByteRepr, scalars::EdwardsScalar};

impl Group for EdwardsSubgroupPoint {
    type Scalar = EdwardsScalar;

    fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        loop {
            let scalar = EdwardsScalar::try_random(rng)?;
            if !bool::from(scalar.is_zero()) {
                return Ok(Self::GENERATOR * scalar);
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
}

impl GroupEncoding for EdwardsSubgroupPoint {
    type Repr = ByteRepr<57>;

    fn from_bytes(bytes: &Self::Repr) -> CtOption<Self> {
        Self::decompress(&CompressedEdwardsY(bytes.0))
    }

    /// Checks the subgroup as [`Self::from_bytes`] does, because every value must be in it.
    fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
        Self::from_bytes(bytes)
    }

    fn to_bytes(&self) -> Self::Repr {
        ByteRepr(self.compress().0)
    }
}

impl PrimeGroup for EdwardsSubgroupPoint {}
