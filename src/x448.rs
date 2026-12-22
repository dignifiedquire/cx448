//! X448 elliptic curve Diffie-Hellman key exchange, as specified in [RFC 7748][rfc7748].
//!
//! This module provides two levels of API: the byte-oriented [`x448`] function of the RFC,
//! and typed keys for static and ephemeral Diffie-Hellman.
//!
//! # Examples
//!
//! Alice generates an [`EphemeralSecret`] with the [`Generate`] trait and derives its
//! [`PublicKey`]. The trait takes a cryptographically secure random number generator of
//! `rand_core`, here `rng`:
//!
//! ```
//! # #[cfg(feature = "rand_core")] {
//! # use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
//! # let mut rng = ChaCha8Rng::from_seed([7; 32]);
//! use cx448::{
//!     Generate,
//!     x448::{EphemeralSecret, PublicKey},
//! };
//!
//! let alice_secret = EphemeralSecret::generate_from_rng(&mut rng);
//! let alice_public = PublicKey::from(&alice_secret);
//! # }
//! ```
//!
//! Bob does the same:
//!
//! ```
//! # #[cfg(feature = "rand_core")] {
//! # use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
//! # use cx448::{Generate, x448::{EphemeralSecret, PublicKey}};
//! # let mut rng = ChaCha8Rng::from_seed([7; 32]);
//! let bob_secret = EphemeralSecret::generate_from_rng(&mut rng);
//! let bob_public = PublicKey::from(&bob_secret);
//! # }
//! ```
//!
//! The two parties exchange their public keys. Alice computes the shared secret from her
//! secret key and Bob's public key:
//!
//! ```
//! # #[cfg(feature = "rand_core")] {
//! # use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
//! # use cx448::{Generate, x448::{EphemeralSecret, PublicKey}};
//! # let mut rng = ChaCha8Rng::from_seed([7; 32]);
//! # let alice_secret = EphemeralSecret::generate_from_rng(&mut rng);
//! # let alice_public = PublicKey::from(&alice_secret);
//! # let bob_secret = EphemeralSecret::generate_from_rng(&mut rng);
//! # let bob_public = PublicKey::from(&bob_secret);
//! let alice_shared_secret = alice_secret.diffie_hellman(&bob_public);
//! # }
//! ```
//!
//! Bob computes it from his secret key and Alice's public key:
//!
//! ```
//! # #[cfg(feature = "rand_core")] {
//! # use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
//! # use cx448::{Generate, x448::{EphemeralSecret, PublicKey}};
//! # let mut rng = ChaCha8Rng::from_seed([7; 32]);
//! # let alice_secret = EphemeralSecret::generate_from_rng(&mut rng);
//! # let alice_public = PublicKey::from(&alice_secret);
//! # let bob_secret = EphemeralSecret::generate_from_rng(&mut rng);
//! # let bob_public = PublicKey::from(&bob_secret);
//! let bob_shared_secret = bob_secret.diffie_hellman(&alice_public);
//! # }
//! ```
//!
//! Both values are equal:
//!
//! ```
//! # #[cfg(feature = "rand_core")] {
//! # use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
//! # use cx448::{Generate, x448::{EphemeralSecret, PublicKey}};
//! # let mut rng = ChaCha8Rng::from_seed([7; 32]);
//! # let alice_secret = EphemeralSecret::generate_from_rng(&mut rng);
//! # let alice_public = PublicKey::from(&alice_secret);
//! # let bob_secret = EphemeralSecret::generate_from_rng(&mut rng);
//! # let bob_public = PublicKey::from(&bob_secret);
//! # let alice_shared_secret = alice_secret.diffie_hellman(&bob_public);
//! # let bob_shared_secret = bob_secret.diffie_hellman(&alice_public);
//! assert_eq!(alice_shared_secret.as_bytes(), bob_shared_secret.as_bytes());
//! # }
//! ```
//!
//! The shared secret is the input of a key derivation function. [Section 6 of RFC
//! 7748][rfc7748-6] derives a symmetric key from it together with both public keys.
//!
//! An [`EphemeralSecret`] cannot be reused. A [`StaticSecret`] performs the same exchange
//! with a long-term secret key.
//!
//! [rfc7748]: https://www.rfc-editor.org/rfc/rfc7748
//! [rfc7748-6]: https://www.rfc-editor.org/rfc/rfc7748#section-6
//! [`Generate`]: https://docs.rs/crypto-common/latest/crypto_common/trait.Generate.html

use core::fmt;

use subtle::{Choice, ConstantTimeEq};

use crate::{
    field::FieldElement,
    point::{
        DECAF_X448_BASE_POINT, XCoordinate, XPrivateKey, decaf_x448, decaf_x448_derive_public_key,
    },
};

/// The X448 basepoint, for use with the bare, byte-oriented [`x448`] function.
///
/// This is provided for people who cannot use the typed DH API for some reason.
pub const X448_BASEPOINT_BYTES: [u8; 56] = DECAF_X448_BASE_POINT.0;

/// Returns whether the point with u-coordinate `u` has an order dividing four.
///
/// Those points are `(0, 0)` and the two with `u = 1` and `u = -1`.
fn is_low_order(u: &[u8; 56]) -> Choice {
    let u = FieldElement::deserialize_reduce(u);
    let minus_one = FieldElement::ZERO.sub(&FieldElement::ONE);
    u.eq(&FieldElement::ZERO) | u.eq(&FieldElement::ONE) | u.eq(&minus_one)
}

/// The bare, byte-oriented X448 function of [RFC 7748][rfc7748], with a check for an all-zero
/// output.
///
/// This can be used with [`X448_BASEPOINT_BYTES`] for people who cannot use the better and
/// safer ephemeral DH API.
///
/// # Returns
///
/// Returns `None` if the output is all zero, which happens when `point_bytes` is a point of
/// low order. [Section 6.2 of RFC 7748][rfc7748-6.2] allows both sides to check for the
/// all-zero value and abort. The [`x448_unchecked`] function returns that value instead.
///
/// The check branches on whether the output is all zero. Apart from that, the function runs
/// in constant time.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "rand_core")] {
/// # use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
/// # let mut rng = ChaCha8Rng::from_seed([7; 32]);
/// use cx448::{
///     Generate,
///     x448::{PublicKey, StaticSecret, x448},
/// };
///
/// // Generate Alice's key pair.
/// let alice_secret = StaticSecret::generate_from_rng(&mut rng);
/// let alice_public = PublicKey::from(&alice_secret);
///
/// // Generate Bob's key pair.
/// let bob_secret = StaticSecret::generate_from_rng(&mut rng);
/// let bob_public = PublicKey::from(&bob_secret);
///
/// // Alice and Bob should now exchange their public keys.
///
/// // Once they've done so, they may generate a shared secret.
/// let alice_shared = x448(alice_secret.to_bytes(), bob_public.to_bytes());
/// let bob_shared = x448(bob_secret.to_bytes(), alice_public.to_bytes());
///
/// assert!(alice_shared.is_some());
/// assert_eq!(alice_shared, bob_shared);
/// # }
/// ```
///
/// [rfc7748]: https://www.rfc-editor.org/rfc/rfc7748
/// [rfc7748-6.2]: https://www.rfc-editor.org/rfc/rfc7748#section-6.2
#[must_use]
pub fn x448(scalar_bytes: [u8; 56], point_bytes: [u8; 56]) -> Option<[u8; 56]> {
    let mut secret = XPrivateKey(scalar_bytes);
    let coordinate: Option<XCoordinate> = decaf_x448(&XCoordinate(point_bytes), &secret).into();
    crate::point::decaf_bzero!(secret);
    coordinate.map(|coordinate| coordinate.0)
}

/// The bare, byte-oriented X448 function, exactly as specified in [RFC 7748][rfc7748].
///
/// This can be used with [`X448_BASEPOINT_BYTES`] for people who cannot use the better and
/// safer ephemeral DH API.
///
/// # Returns
///
/// Returns the output without a check. It is all zero when `point_bytes` is a point of low
/// order, and the [`x448`] function returns `None` in that case.
///
/// [rfc7748]: https://www.rfc-editor.org/rfc/rfc7748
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

/// A Diffie-Hellman public key.
///
/// Each party computes this from their [`EphemeralSecret`] or [`StaticSecret`] with
/// `PublicKey::from`, and sends it to their counterparty as a byte array.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PublicKey(XCoordinate);

impl PublicKey {
    /// Convert a byte slice into a public key.
    ///
    /// # Returns
    ///
    /// Returns `None` if the slice is not 56 bytes long, or if it is a point of low order. A
    /// key exchange with such a point is non-contributory, see
    /// [`SharedSecret::was_contributory`].
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let public_key = Self::from_bytes_unchecked(bytes)?;
        if bool::from(is_low_order(&public_key.0.0)) {
            return None;
        }
        Some(public_key)
    }

    /// Convert a byte slice into a public key, without the check for a point of low order.
    ///
    /// A key exchange with a point of low order is non-contributory. Use
    /// [`SharedSecret::was_contributory`] to detect this.
    ///
    /// # Returns
    ///
    /// Returns `None` if the slice is not 56 bytes long.
    #[must_use]
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Option<Self> {
        <[u8; 56]>::try_from(bytes)
            .ok()
            .map(|bytes| Self(XCoordinate(bytes)))
    }

    /// Convert this public key to a byte array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 56] {
        self.0.0
    }

    /// View this public key as a byte array.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 56] {
        &self.0.0
    }
}

impl AsRef<[u8]> for PublicKey {
    /// View this public key as a byte array.
    fn as_ref(&self) -> &[u8] {
        &self.0.0
    }
}

impl From<&StaticSecret> for PublicKey {
    /// Given an X448 [`StaticSecret`] key, compute its corresponding [`PublicKey`].
    fn from(secret: &StaticSecret) -> Self {
        Self(decaf_x448_derive_public_key(&secret.0))
    }
}

impl From<&EphemeralSecret> for PublicKey {
    /// Given an X448 [`EphemeralSecret`] key, compute its corresponding [`PublicKey`].
    fn from(secret: &EphemeralSecret) -> Self {
        Self(decaf_x448_derive_public_key(&secret.0))
    }
}

/// The result of a Diffie-Hellman key exchange.
///
/// Each party computes this using their [`EphemeralSecret`] or [`StaticSecret`] and their
/// counterparty's [`PublicKey`].
#[allow(missing_copy_implementations, reason = "it holds a secret")]
pub struct SharedSecret([u8; 56]);

impl SharedSecret {
    /// Convert this shared secret to a byte array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 56] {
        self.0
    }

    /// View this shared secret key as a byte array.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 56] {
        &self.0
    }

    /// Ensure in constant-time that this shared secret did not result from a key exchange
    /// with non-contributory behaviour.
    ///
    /// A public key that is a point of low order forces the shared secret to be all zero for
    /// every secret key, so the other party contributes nothing to it.
    /// [Section 7 of RFC 7748][rfc7748-7] describes this, and allows an implementation to
    /// detect it by checking for the all-zero output.
    ///
    /// A [`PublicKey`] from [`PublicKey::from_bytes`] is never a point of low order. This
    /// check serves a key exchange with a [`PublicKey`] from
    /// [`PublicKey::from_bytes_unchecked`].
    ///
    /// # Returns
    ///
    /// Returns `true` if the key exchange was contributory (good), and `false` otherwise
    /// (can be bad for some protocols).
    ///
    /// # Examples
    ///
    /// ```
    /// use cx448::x448::{PublicKey, StaticSecret};
    ///
    /// let secret = StaticSecret::from([1; 56]);
    /// let low_order = PublicKey::from_bytes_unchecked(&[0; 56]).expect("it has 56 bytes");
    ///
    /// let shared_secret = secret.diffie_hellman(&low_order);
    /// assert!(!shared_secret.was_contributory());
    /// ```
    ///
    /// [rfc7748-7]: https://www.rfc-editor.org/rfc/rfc7748#section-7
    #[must_use]
    pub fn was_contributory(&self) -> bool {
        !bool::from(self.0.ct_eq(&[0; 56]))
    }
}

impl AsRef<[u8]> for SharedSecret {
    /// View this shared secret key as a byte array.
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSecret").finish_non_exhaustive()
    }
}

/// A short-lived Diffie-Hellman secret key that can only be used to compute a single
/// [`SharedSecret`].
///
/// The [`EphemeralSecret::diffie_hellman`] method consumes the secret key, and there are no
/// serialization methods defined. This means that an [`EphemeralSecret`] can only be
/// generated from fresh randomness, and that the compiler statically checks that it is used
/// at most once.
///
/// Generate a new [`EphemeralSecret`] with the [`Generate`] trait, which the `rand_core`
/// feature implements for this type. The `zeroize` feature wipes the secret key on drop.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "rand_core")] {
/// # use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
/// # let mut rng = ChaCha8Rng::from_seed([7; 32]);
/// use cx448::{
///     Generate,
///     x448::{EphemeralSecret, PublicKey},
/// };
///
/// let secret = EphemeralSecret::generate_from_rng(&mut rng);
/// let public = PublicKey::from(&secret);
/// # }
/// ```
///
/// [`Generate`]: https://docs.rs/crypto-common/latest/crypto_common/trait.Generate.html
#[allow(missing_copy_implementations, reason = "it holds a secret")]
pub struct EphemeralSecret(XPrivateKey);

impl EphemeralSecret {
    /// Perform a Diffie-Hellman key agreement between `self` and `their_public` key to
    /// produce a [`SharedSecret`].
    #[must_use]
    pub fn diffie_hellman(self, their_public: &PublicKey) -> SharedSecret {
        SharedSecret(shared(&self.0, their_public))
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

/// A Diffie-Hellman secret key that can be used to compute multiple [`SharedSecret`]s.
///
/// The [`StaticSecret::diffie_hellman`] method does not consume the secret key, and the type
/// provides serialization methods to save and load key material. This means that the secret
/// may be used multiple times, and that it may be a long-term key.
///
/// Generate a new [`StaticSecret`] with the [`Generate`] trait, which the `rand_core`
/// feature implements for this type, or load one with `StaticSecret::from`. The `zeroize`
/// feature wipes the secret key on drop.
///
/// # Warning
///
/// If you're uncertain about whether you should use this, then you likely should not be
/// using this. Use an [`EphemeralSecret`] wherever the protocol allows it, as that type
/// enforces at compile-time that secret keys are never reused, and key reuse can have very
/// serious security implications for many protocols.
///
/// # Examples
///
/// ```
/// # #[cfg(feature = "rand_core")] {
/// # use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
/// # let mut rng = ChaCha8Rng::from_seed([7; 32]);
/// use cx448::{
///     Generate,
///     x448::{PublicKey, StaticSecret},
/// };
///
/// let secret = StaticSecret::generate_from_rng(&mut rng);
///
/// // Save the key material, and load it again later.
/// let saved = secret.to_bytes();
/// let loaded = StaticSecret::from(saved);
///
/// assert_eq!(PublicKey::from(&loaded), PublicKey::from(&secret));
/// # }
/// ```
///
/// [`Generate`]: https://docs.rs/crypto-common/latest/crypto_common/trait.Generate.html
#[allow(missing_copy_implementations, reason = "it holds a secret")]
#[derive(Clone)]
pub struct StaticSecret(XPrivateKey);

impl StaticSecret {
    /// Perform a Diffie-Hellman key agreement between `self` and `their_public` key to
    /// produce a [`SharedSecret`].
    #[must_use]
    pub fn diffie_hellman(&self, their_public: &PublicKey) -> SharedSecret {
        SharedSecret(shared(&self.0, their_public))
    }

    /// Extract this key's bytes for serialization.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 56] {
        *self.0.as_bytes()
    }

    /// View this key as a byte array.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 56] {
        self.0.as_bytes()
    }
}

impl From<[u8; 56]> for StaticSecret {
    /// Load a secret key from a byte array.
    ///
    /// Any 56 bytes are a secret key. They are kept as given and clamped each time the key
    /// is used, as [Section 5 of RFC 7748][rfc7748-5] specifies.
    ///
    /// [rfc7748-5]: https://www.rfc-editor.org/rfc/rfc7748#section-5
    fn from(bytes: [u8; 56]) -> Self {
        Self(XPrivateKey(bytes))
    }
}

impl AsRef<[u8]> for StaticSecret {
    /// View this key as a byte array.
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
