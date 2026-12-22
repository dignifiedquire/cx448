//! X448 key agreement of RFC 7748.

use core::fmt;

use subtle::{Choice, ConstantTimeEq};

use crate::{
    field::FieldElement,
    point::{
        DECAF_X448_BASE_POINT, XCoordinate, XPrivateKey, decaf_x448, decaf_x448_derive_public_key,
    },
};

/// The encoded u-coordinate of the X448 base point.
pub const X448_BASEPOINT_BYTES: [u8; 56] = DECAF_X448_BASE_POINT.0;

/// Returns whether the point with u-coordinate `u` has an order dividing four.
///
/// Those points are `(0, 0)` and the two with `u = 1` and `u = -1`.
fn is_low_order(u: &[u8; 56]) -> Choice {
    let u = FieldElement::deserialize_reduce(u);
    let minus_one = FieldElement::ZERO.sub(&FieldElement::ONE);
    u.eq(&FieldElement::ZERO) | u.eq(&FieldElement::ONE) | u.eq(&minus_one)
}

/// Returns the u-coordinate of `scalar_bytes` times the point with u-coordinate
/// `point_bytes`, or `None` if it is all zero, as it is for a point of low order.
#[must_use]
pub fn x448(scalar_bytes: [u8; 56], point_bytes: [u8; 56]) -> Option<[u8; 56]> {
    let mut secret = XPrivateKey(scalar_bytes);
    let coordinate: Option<XCoordinate> = decaf_x448(&XCoordinate(point_bytes), &secret).into();
    crate::point::decaf_bzero!(secret);
    coordinate.map(|coordinate| coordinate.0)
}

/// Returns the u-coordinate of `scalar_bytes` times the point with u-coordinate
/// `point_bytes`, which is all zero if that point has low order.
#[must_use]
pub fn x448_unchecked(scalar_bytes: [u8; 56], point_bytes: [u8; 56]) -> [u8; 56] {
    let mut secret = XPrivateKey(scalar_bytes);
    let coordinate = shared(&secret, &PublicKey(XCoordinate(point_bytes)));
    crate::point::decaf_bzero!(secret);
    coordinate
}

/// Returns the shared u-coordinate, which is all zero for a point of low order.
fn shared(secret: &XPrivateKey, public_key: &PublicKey) -> [u8; 56] {
    decaf_x448(&public_key.0, secret)
        .unwrap_or(XCoordinate([0; 56]))
        .0
}

/// The u-coordinate of a point on Curve448.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PublicKey(XCoordinate);

impl PublicKey {
    /// Returns the public key with the given bytes, or `None` if they are not 56 bytes or
    /// encode a point of low order.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let public_key = Self::from_bytes_unchecked(bytes)?;
        if bool::from(is_low_order(&public_key.0.0)) {
            return None;
        }
        Some(public_key)
    }

    /// Returns the public key with the given bytes, or `None` if they are not 56 bytes.
    #[must_use]
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Option<Self> {
        <[u8; 56]>::try_from(bytes)
            .ok()
            .map(|bytes| Self(XCoordinate(bytes)))
    }

    /// Returns the bytes of the public key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 56] {
        self.0.0
    }

    /// Returns a reference to the bytes of the public key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 56] {
        &self.0.0
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0.0
    }
}

impl From<&StaticSecret> for PublicKey {
    fn from(secret: &StaticSecret) -> Self {
        Self(decaf_x448_derive_public_key(&secret.0))
    }
}

impl From<&EphemeralSecret> for PublicKey {
    fn from(secret: &EphemeralSecret) -> Self {
        Self(decaf_x448_derive_public_key(&secret.0))
    }
}

/// The result of a key agreement.
#[allow(missing_copy_implementations, reason = "it holds a secret")]
pub struct SharedSecret([u8; 56]);

impl SharedSecret {
    /// Returns the bytes of the shared secret.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 56] {
        self.0
    }

    /// Returns a reference to the bytes of the shared secret.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 56] {
        &self.0
    }

    /// Returns `false` if the shared secret is all zero, as it is for a public key of low order.
    #[must_use]
    pub fn was_contributory(&self) -> bool {
        !bool::from(self.0.ct_eq(&[0; 56]))
    }
}

impl AsRef<[u8]> for SharedSecret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSecret").finish_non_exhaustive()
    }
}

/// A secret key for a single key agreement.
#[allow(missing_copy_implementations, reason = "it holds a secret")]
pub struct EphemeralSecret(XPrivateKey);

impl EphemeralSecret {
    /// Returns the secret shared with the holder of `public_key`, and consumes the key.
    #[must_use]
    pub fn diffie_hellman(self, public_key: &PublicKey) -> SharedSecret {
        SharedSecret(shared(&self.0, public_key))
    }
}

#[cfg(feature = "rand_core")]
impl crypto_common::Generate for EphemeralSecret {
    fn try_generate_from_rng<R: rand_core::TryCryptoRng + ?Sized>(
        rng: &mut R,
    ) -> Result<Self, R::Error> {
        let mut bytes = [0; 56];
        let filled = rng.try_fill_bytes(&mut bytes);
        let key = filled.map(|()| Self(XPrivateKey(bytes)));
        crate::point::decaf_bzero!(bytes);
        key
    }
}

impl fmt::Debug for EphemeralSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralSecret").finish_non_exhaustive()
    }
}

/// A secret key for any number of key agreements.
#[allow(missing_copy_implementations, reason = "it holds a secret")]
#[derive(Clone)]
pub struct StaticSecret(XPrivateKey);

impl StaticSecret {
    /// Returns the secret shared with the holder of `their_public`.
    #[must_use]
    pub fn diffie_hellman(&self, their_public: &PublicKey) -> SharedSecret {
        SharedSecret(shared(&self.0, their_public))
    }

    /// Returns the bytes of the secret key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 56] {
        *self.0.as_bytes()
    }

    /// Returns a reference to the bytes of the secret key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 56] {
        self.0.as_bytes()
    }
}

impl From<[u8; 56]> for StaticSecret {
    fn from(bytes: [u8; 56]) -> Self {
        Self(XPrivateKey(bytes))
    }
}

impl AsRef<[u8]> for StaticSecret {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

#[cfg(feature = "rand_core")]
impl crypto_common::Generate for StaticSecret {
    fn try_generate_from_rng<R: rand_core::TryCryptoRng + ?Sized>(
        rng: &mut R,
    ) -> Result<Self, R::Error> {
        let mut bytes = [0; 56];
        let filled = rng.try_fill_bytes(&mut bytes);
        let key = filled.map(|()| Self(XPrivateKey(bytes)));
        crate::point::decaf_bzero!(bytes);
        key
    }
}

impl fmt::Debug for StaticSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticSecret").finish_non_exhaustive()
    }
}

#[cfg(feature = "zeroize")]
mod zeroization {
    use zeroize::{Zeroize, ZeroizeOnDrop};

    use super::{EphemeralSecret, SharedSecret, StaticSecret};

    macro_rules! zeroize_on_drop {
        ($($name:ident),*) => {
            $(
                impl Zeroize for $name {
                    fn zeroize(&mut self) {
                        self.0.zeroize();
                    }
                }

                impl Drop for $name {
                    fn drop(&mut self) {
                        self.zeroize();
                    }
                }

                impl ZeroizeOnDrop for $name {}
            )*
        };
    }

    zeroize_on_drop!(EphemeralSecret, SharedSecret, StaticSecret);
}
