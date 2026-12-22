//! Ed448 key generation, signing, and verification, as specified in [RFC 8032][rfc8032].
//!
//! # Examples
//!
//! A [`SigningKey`] includes both the secret and the public half of an asymmetric key.
//! Generate one with the [`Generate`] trait, which takes a cryptographically secure
//! pseudorandom number generator (CSPRNG) of `rand_core`, here `csprng`:
//!
//! ```
//! # #[cfg(feature = "rand_core")] {
//! # use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
//! # let mut csprng = ChaCha8Rng::from_seed([7; 32]);
//! use cx448::{Generate, SigningKey};
//!
//! let signing_key: SigningKey = SigningKey::generate_from_rng(&mut csprng);
//! # }
//! ```
//!
//! The `signing_key` signs a message:
//!
//! ```
//! # use cx448::SigningKey;
//! # let signing_key = SigningKey::from_bytes(&[7; 57]);
//! use cx448::Signature;
//!
//! let message: &[u8] = b"a message to sign";
//! let signature: Signature = signing_key.sign_raw(message);
//! ```
//!
//! The [`VerifyingKey`], the public half of the `signing_key`, verifies the signature:
//!
//! ```
//! # use cx448::SigningKey;
//! # let signing_key = SigningKey::from_bytes(&[7; 57]);
//! # let message: &[u8] = b"a message to sign";
//! # let signature = signing_key.sign_raw(message);
//! use cx448::VerifyingKey;
//!
//! let verifying_key: VerifyingKey = signing_key.verifying_key();
//! assert!(verifying_key.verify_raw(message, &signature).is_ok());
//! ```
//!
//! ## Serialisation
//!
//! [`VerifyingKey`]s, [`SigningKey`]s, and [`Signature`]s are serialised into byte arrays
//! with `to_bytes()`. The bytes of a [`SigningKey`] are its [`SecretKey`] and must stay
//! secret.
//!
//! ```
//! # use cx448::SigningKey;
//! # let signing_key = SigningKey::from_bytes(&[7; 57]);
//! # let message: &[u8] = b"a message to sign";
//! # let signature = signing_key.sign_raw(message);
//! use cx448::ed448::{SecretKey, SignatureBytes};
//!
//! let verifying_key_bytes: [u8; 57] = signing_key.verifying_key().to_bytes();
//! let secret_key_bytes: SecretKey = signing_key.to_bytes();
//! let signature_bytes: SignatureBytes = signature.to_bytes();
//! ```
//!
//! They are decoded from bytes with `from_bytes()`:
//!
//! ```
//! # use cx448::{Signature, SignatureError, VerifyingKey};
//! # use cx448::SigningKey;
//! # let signing_key = SigningKey::from_bytes(&[7; 57]);
//! # let message: &[u8] = b"a message to sign";
//! # let signature = signing_key.sign_raw(message);
//! # let verifying_key_bytes = signing_key.verifying_key().to_bytes();
//! # let secret_key_bytes = signing_key.to_bytes();
//! # let signature_bytes = signature.to_bytes();
//! let verifying_key: VerifyingKey = VerifyingKey::from_bytes(&verifying_key_bytes)?;
//! let signing_key: SigningKey = SigningKey::from_bytes(&secret_key_bytes);
//! let signature: Signature = Signature::from_bytes(&signature_bytes);
//! # Ok::<(), SignatureError>(())
//! ```
//!
//! ### PKCS#8 Key Encoding
//!
//! PKCS#8 is a private key format with support for multiple algorithms.
//! [RFC 8410][rfc8410] specifies how it carries Ed448 keys. Decoding needs the `pkcs8` crate
//! feature, and encoding needs the `alloc` feature as well.
//!
//! The following traits decode and encode [`SigningKey`] and [`VerifyingKey`]. The `pkcs8`
//! crate is re-exported from the top level of this crate:
//!
//! - [`pkcs8::DecodePrivateKey`]: decode private keys from PKCS#8
//! - [`pkcs8::EncodePrivateKey`]: encode private keys to PKCS#8
//! - [`pkcs8::DecodePublicKey`]: decode public keys from PKCS#8
//! - [`pkcs8::EncodePublicKey`]: encode public keys to PKCS#8
//!
//! #### Example
//!
//! ```
//! # #[cfg(all(feature = "alloc", feature = "pkcs8"))] {
//! # use cx448::SigningKey;
//! # let signing_key = SigningKey::from_bytes(&[7; 57]);
//! use cx448::pkcs8::{DecodePrivateKey, EncodePrivateKey};
//!
//! let document = signing_key.to_pkcs8_der().expect("the key encodes");
//! let decoded = SigningKey::from_pkcs8_der(document.as_bytes()).expect("the document decodes");
//!
//! assert_eq!(decoded, signing_key);
//! # }
//! ```
//!
//! [rfc8032]: https://www.rfc-editor.org/rfc/rfc8032
//! [rfc8410]: https://www.rfc-editor.org/rfc/rfc8410
//! [`Generate`]: https://docs.rs/crypto-common/latest/crypto_common/trait.Generate.html
//! [`pkcs8::DecodePrivateKey`]: https://docs.rs/pkcs8/latest/pkcs8/trait.DecodePrivateKey.html
//! [`pkcs8::EncodePrivateKey`]: https://docs.rs/pkcs8/latest/pkcs8/trait.EncodePrivateKey.html
//! [`pkcs8::DecodePublicKey`]: https://docs.rs/pkcs8/latest/pkcs8/trait.DecodePublicKey.html
//! [`pkcs8::EncodePublicKey`]: https://docs.rs/pkcs8/latest/pkcs8/trait.EncodePublicKey.html

#[cfg(feature = "pkcs8")]
mod pkcs8;
#[cfg(feature = "signature")]
mod signature;

use core::{
    fmt::{self, Formatter},
    hash::{Hash, Hasher},
};

#[cfg(feature = "pkcs8")]
pub use pkcs8::{ED448_ALGORITHM_ID, ED448_ALGORITHM_OID};
use shake::Shake256;
use subtle::{Choice, ConstantTimeEq};

pub use crate::eddsa::SignatureError;
use crate::{
    eddsa::{
        self, EDDSA_PREHASH_BYTES, Keypair, Mode, PrivateKey, verify_decoded,
        verify_prehash_decoded,
    },
    edwards::PointBytes,
    point::{EddsaPoint, Point},
};

/// Ed448 secret key as defined in [RFC8032 § 5.2.5]:
///
/// > The private key is 57 octets (456 bits, corresponding to b) of
/// > cryptographically secure random data.
///
/// [RFC8032 § 5.2.5]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2.5
pub type SecretKey = [u8; 57];

/// Ed448 signature serialized as a byte array.
pub type SignatureBytes = [u8; 114];

/// Ed448 signature.
///
/// This type represents a container for the byte serialization of an Ed448 signature, and
/// does not necessarily represent well-formed field or curve elements.
///
/// The `verify_*` functions of [`VerifyingKey`] reject invalid elements at the time a
/// signature is verified.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Signature(eddsa::Signature);

impl Signature {
    /// Size of an encoded Ed448 signature in bytes.
    pub const BYTE_SIZE: usize = 114;

    /// Parse an Ed448 signature from a byte array.
    #[must_use]
    pub fn from_bytes(bytes: &SignatureBytes) -> Self {
        Self(eddsa::Signature::from_bytes(bytes))
    }

    /// Return the inner byte array.
    #[must_use]
    pub fn to_bytes(&self) -> SignatureBytes {
        self.0.to_bytes()
    }

    /// Bytes for the `R` component of a signature.
    #[must_use]
    pub fn r_bytes(&self) -> &[u8; 57] {
        &self.0.r.0
    }

    /// Bytes for the `s` component of a signature.
    #[must_use]
    pub fn s_bytes(&self) -> &[u8; 57] {
        &self.0.s
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = SignatureError;

    /// Parse an Ed448 signature from a byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`SignatureError`] if the input byte slice is not 114 bytes long.
    fn try_from(bytes: &[u8]) -> Result<Self, SignatureError> {
        SignatureBytes::try_from(bytes)
            .map(|bytes| Self::from_bytes(&bytes))
            .map_err(|_| SignatureError::InvalidSignatureLength)
    }
}

impl From<SignatureBytes> for Signature {
    /// Parse an Ed448 signature from a byte array.
    fn from(bytes: SignatureBytes) -> Self {
        Self::from_bytes(&bytes)
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signature")
            .field("R", self.r_bytes())
            .field("s", self.s_bytes())
            .finish()
    }
}

/// Ed448 signing key which can be used to produce signatures.
///
/// It includes both the secret and the public half of an asymmetric key. Generate a new
/// [`SigningKey`] with the [`Generate`] trait, which the `rand_core` feature implements for
/// this type, or construct one from a [`SecretKey`] with [`SigningKey::from_bytes`]. The
/// `zeroize` feature wipes the secret half on drop.
///
/// [`Generate`]: https://docs.rs/crypto-common/latest/crypto_common/trait.Generate.html
#[derive(Clone)]
pub struct SigningKey {
    keypair: Keypair,
    verifying_key: VerifyingKey,
}

impl SigningKey {
    /// Construct a [`SigningKey`] from a [`SecretKey`].
    #[must_use]
    pub fn from_bytes(secret_key: &SecretKey) -> Self {
        Self::from(secret_key)
    }

    /// Convert this [`SigningKey`] into a [`SecretKey`].
    #[must_use]
    pub fn to_bytes(&self) -> SecretKey {
        *self.keypair.private_key().as_bytes()
    }

    /// Convert this [`SigningKey`] into a [`SecretKey`] reference.
    #[must_use]
    pub fn as_bytes(&self) -> &SecretKey {
        self.keypair.private_key().as_bytes()
    }

    /// Get the [`VerifyingKey`] for this [`SigningKey`].
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    /// Sign a `message` with this [`SigningKey`] using the Ed448 algorithm defined in
    /// [RFC8032 §5.2][rfc8032], with an empty context.
    ///
    /// # Returns
    ///
    /// An Ed448 [`Signature`] on the `message`.
    ///
    /// [rfc8032]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2
    #[must_use]
    pub fn sign_raw(&self, message: &[u8]) -> Signature {
        Signature(self.keypair.sign_without_context(message))
    }

    /// Sign a `message` with this [`SigningKey`] and a `context` using the Ed448 algorithm
    /// defined in [RFC8032 §5.2][rfc8032].
    ///
    /// # Inputs
    ///
    /// * `context` is a context string, up to 255 bytes inclusive, which may be used to
    ///   provide additional domain separation.
    /// * `message` is the message to be signed.
    ///
    /// # Returns
    ///
    /// An Ed448 [`Signature`] on the `message`.
    ///
    /// # Errors
    ///
    /// Returns a [`SignatureError`] if the `context` is longer than 255 bytes.
    ///
    /// # Examples
    ///
    /// A context separates the signatures of one protocol or usage from those of another. A
    /// signature made with one context does not verify with another, even on the same
    /// message and with the same key. [RFC8032 §8.3][rfc8032-8.3] recommends a constant
    /// string specified by the protocol.
    ///
    /// ```
    /// use cx448::SigningKey;
    ///
    /// # let signing_key = SigningKey::from_bytes(&[7; 57]);
    /// let context: &[u8] = b"example protocol v1";
    /// let message: &[u8] = b"a message to sign";
    ///
    /// let signature = signing_key.sign_ctx(context, message)?;
    ///
    /// let verifying_key = signing_key.verifying_key();
    /// assert!(
    ///     verifying_key
    ///         .verify_ctx(context, message, &signature)
    ///         .is_ok()
    /// );
    /// assert!(verifying_key.verify_raw(message, &signature).is_err());
    /// # Ok::<(), cx448::SignatureError>(())
    /// ```
    ///
    /// [rfc8032]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2
    /// [rfc8032-8.3]: https://www.rfc-editor.org/rfc/rfc8032#section-8.3
    pub fn sign_ctx(&self, context: &[u8], message: &[u8]) -> Result<Signature, SignatureError> {
        self.keypair
            .decaf_ed448_keypair_sign(message, Mode::Ed448, context)
            .map(Signature)
    }

    /// Sign a prehashed message with this [`SigningKey`] using the Ed448ph algorithm defined
    /// in [RFC8032 §5.2][rfc8032].
    ///
    /// # Inputs
    ///
    /// * `context` is a context string, up to 255 bytes inclusive, which may be used to
    ///   provide additional domain separation.
    /// * `prehash` is an instantiated [`Shake256`] hasher which has had the message to be
    ///   signed previously fed into its state.
    ///
    /// # Returns
    ///
    /// An Ed448ph [`Signature`] on the prehashed message.
    ///
    /// # Errors
    ///
    /// Returns a [`SignatureError`] if the `context` is longer than 255 bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use cx448::{
    ///     SigningKey,
    ///     shake::{Shake256, digest::Update},
    /// };
    ///
    /// # let signing_key = SigningKey::from_bytes(&[7; 57]);
    /// let message: &[u8] = b"a message to sign";
    ///
    /// // Create a hash digest object which we'll feed the message into:
    /// let mut prehashed = Shake256::default();
    /// prehashed.update(message);
    ///
    /// let context: &[u8] = b"example protocol v1";
    /// let signature = signing_key.sign_prehashed(context, &prehashed)?;
    ///
    /// let verifying_key = signing_key.verifying_key();
    /// assert!(
    ///     verifying_key
    ///         .verify_prehashed(context, &prehashed, &signature)
    ///         .is_ok()
    /// );
    /// # Ok::<(), cx448::SignatureError>(())
    /// ```
    ///
    /// [rfc8032]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2
    pub fn sign_prehashed(
        &self,
        context: &[u8],
        prehash: &Shake256,
    ) -> Result<Signature, SignatureError> {
        self.keypair
            .decaf_ed448_keypair_sign_prehash(prehash, context)
            .map(Signature)
    }

    /// Sign a `prehashed_message` with this [`SigningKey`] using the Ed448ph algorithm
    /// defined in [RFC8032 §5.2][rfc8032].
    ///
    /// # Inputs
    ///
    /// * `context` is a context string, up to 255 bytes inclusive, which may be used to
    ///   provide additional domain separation.
    /// * `prehashed_message` is the 64 bytes of SHAKE256 output of the message to be signed.
    ///
    /// # Returns
    ///
    /// An Ed448ph [`Signature`] on the `prehashed_message`.
    ///
    /// # Errors
    ///
    /// Returns a [`SignatureError`] if the `context` is longer than 255 bytes.
    ///
    /// [rfc8032]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2
    pub fn sign_prehashed_bytes(
        &self,
        context: &[u8],
        prehashed_message: &[u8; EDDSA_PREHASH_BYTES],
    ) -> Result<Signature, SignatureError> {
        self.keypair
            .decaf_ed448_keypair_sign(prehashed_message, Mode::Ed448ph, context)
            .map(Signature)
    }
}

#[cfg(feature = "rand_core")]
impl crypto_common::Generate for SigningKey {
    fn try_generate_from_rng<R: rand_core::TryCryptoRng + ?Sized>(
        rng: &mut R,
    ) -> Result<Self, R::Error> {
        let mut secret = [0; 57];
        let filled = rng.try_fill_bytes(&mut secret);
        let key = filled.map(|()| Self::from(&secret));
        crate::point::decaf_bzero!(secret);
        key
    }
}

impl From<SecretKey> for SigningKey {
    /// Construct a [`SigningKey`] from a [`SecretKey`].
    fn from(secret: SecretKey) -> Self {
        Self::from(&secret)
    }
}

impl From<&SecretKey> for SigningKey {
    /// Construct a [`SigningKey`] from a [`SecretKey`] reference.
    fn from(secret: &SecretKey) -> Self {
        let mut private_key = PrivateKey(*secret);
        let (keypair, point) = Keypair::derive_with_point(&private_key);
        crate::point::decaf_bzero!(private_key);
        let verifying_key = VerifyingKey {
            compressed: *keypair.public_key(),
            point,
        };
        Self {
            keypair,
            verifying_key,
        }
    }
}

impl TryFrom<&[u8]> for SigningKey {
    type Error = SignatureError;

    /// Construct a [`SigningKey`] from a slice of bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`SignatureError`] if the slice is not 57 bytes long.
    fn try_from(bytes: &[u8]) -> Result<Self, SignatureError> {
        SecretKey::try_from(bytes)
            .map(Self::from)
            .map_err(|_| SignatureError::InvalidSecretKeyLength)
    }
}

impl ConstantTimeEq for SigningKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.as_bytes().ct_eq(other.as_bytes())
    }
}

impl PartialEq for SigningKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SigningKey {}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("verifying_key", &self.verifying_key())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for SigningKey {
    fn zeroize(&mut self) {
        self.keypair.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl Drop for SigningKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::ZeroizeOnDrop for SigningKey {}

/// An Ed448 public key.
///
/// The `Eq` and `Hash` impls here use the compressed Edwards y encoding, _not_ the algebraic
/// representation.
// Invariant: `point` is the decoding of `compressed`.
#[derive(Clone, Copy)]
pub struct VerifyingKey {
    compressed: EddsaPoint,
    point: Point,
}

impl VerifyingKey {
    /// Construct a [`VerifyingKey`] from a byte array.
    ///
    /// The bytes are decoded as [RFC8032 §5.2.3][rfc8032-5.2.3] specifies. In addition, the
    /// four points of low order are rejected. The RFC decodes them, and under each of them the
    /// all-zero signature verifies every message.
    ///
    /// # Errors
    ///
    /// Returns a [`SignatureError`] if the bytes do not encode a point of the curve, or if
    /// they encode a point of low order.
    ///
    /// [rfc8032-5.2.3]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2.3
    pub fn from_bytes(bytes: &PointBytes) -> Result<Self, SignatureError> {
        let compressed = EddsaPoint(*bytes);
        let point = Point::point_decode_like_eddsa_and_mul_by_ratio(&compressed);
        Option::<Point>::from(point)
            // Decoding multiplies by the cofactor, so a point of low order gives the identity.
            .filter(|point| !bool::from(point.point_eq(&Point::IDENTITY)))
            .map(|point| Self { compressed, point })
            .ok_or(SignatureError::InvalidPublicKeyBytes)
    }

    /// Convert this public key to a byte array.
    #[must_use]
    pub fn to_bytes(&self) -> PointBytes {
        self.compressed.0
    }

    /// View this public key as a byte array.
    #[must_use]
    pub fn as_bytes(&self) -> &PointBytes {
        &self.compressed.0
    }

    /// Verify a `signature` on a `message` with this public key, using the Ed448 algorithm
    /// with an empty context.
    ///
    /// All `verify_*` functions reject a signature whose scalar `s` is not reduced, as
    /// [RFC8032 §5.2.7][rfc8032-5.2.7] requires. This check is what makes signatures
    /// non-malleable, see [RFC8032 §8.4][rfc8032-8.4]. Verification is not constant-time, as
    /// all of its inputs are public.
    ///
    /// # Errors
    ///
    /// Returns a [`SignatureError`] if the `signature` is not a valid signature created by
    /// the corresponding [`SigningKey`] on the `message`.
    ///
    /// [rfc8032-5.2.7]: https://www.rfc-editor.org/rfc/rfc8032#section-5.2.7
    /// [rfc8032-8.4]: https://www.rfc-editor.org/rfc/rfc8032#section-8.4
    pub fn verify_raw(&self, message: &[u8], signature: &Signature) -> Result<(), SignatureError> {
        self.verify_ctx(&[], message, signature)
    }

    /// Verify a `signature` on a `message` with this public key and a `context`, using the
    /// Ed448 algorithm.
    ///
    /// # Inputs
    ///
    /// * `context` is a context string, up to 255 bytes inclusive, which may be used to
    ///   provide additional domain separation.
    /// * `message` is the message the signature was made on.
    /// * `signature` is a purported Ed448 [`Signature`] on the `message`.
    ///
    /// # Errors
    ///
    /// Returns a [`SignatureError`] if the `signature` is not a valid signature created by
    /// the corresponding [`SigningKey`] on the `message` with the same `context`.
    pub fn verify_ctx(
        &self,
        context: &[u8],
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), SignatureError> {
        verify_decoded(
            &signature.0,
            &self.compressed,
            &self.point,
            message,
            Mode::Ed448,
            context,
        )
    }

    /// Verify a `signature` on a prehashed message using the Ed448ph algorithm.
    ///
    /// # Inputs
    ///
    /// * `context` is a context string, up to 255 bytes inclusive, which may be used to
    ///   provide additional domain separation.
    /// * `prehash` is an instantiated [`Shake256`] hasher which has had the message to be
    ///   verified previously fed into its state.
    /// * `signature` is a purported Ed448ph [`Signature`] on the prehashed message.
    ///
    /// # Errors
    ///
    /// Returns a [`SignatureError`] if the `signature` is not a valid signature created by
    /// the corresponding [`SigningKey`] on the prehashed message with the same
    /// `context`.
    pub fn verify_prehashed(
        &self,
        context: &[u8],
        prehash: &Shake256,
        signature: &Signature,
    ) -> Result<(), SignatureError> {
        verify_prehash_decoded(
            &signature.0,
            &self.compressed,
            &self.point,
            prehash,
            context,
        )
    }

    /// Verify a `signature` on a `prehashed_message` using the Ed448ph algorithm.
    ///
    /// # Inputs
    ///
    /// * `context` is a context string, up to 255 bytes inclusive, which may be used to
    ///   provide additional domain separation.
    /// * `prehashed_message` is the 64 bytes of SHAKE256 output of the message to be
    ///   verified.
    /// * `signature` is a purported Ed448ph [`Signature`] on the `prehashed_message`.
    ///
    /// # Errors
    ///
    /// Returns a [`SignatureError`] if the `signature` is not a valid signature created by
    /// the corresponding [`SigningKey`] on the `prehashed_message` with the same
    /// `context`.
    pub fn verify_prehashed_bytes(
        &self,
        context: &[u8],
        prehashed_message: &[u8; EDDSA_PREHASH_BYTES],
        signature: &Signature,
    ) -> Result<(), SignatureError> {
        verify_decoded(
            &signature.0,
            &self.compressed,
            &self.point,
            prehashed_message,
            Mode::Ed448ph,
            context,
        )
    }
}

impl AsRef<[u8]> for VerifyingKey {
    /// View this public key as a byte array.
    fn as_ref(&self) -> &[u8] {
        &self.compressed.0
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.compressed == other.compressed
    }
}

impl Eq for VerifyingKey {}

impl Hash for VerifyingKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.compressed.hash(state);
    }
}

impl TryFrom<&[u8]> for VerifyingKey {
    type Error = SignatureError;

    /// Construct a [`VerifyingKey`] from a slice of bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`SignatureError`] if the slice is not 57 bytes long, or if
    /// [`VerifyingKey::from_bytes`] rejects the bytes.
    fn try_from(bytes: &[u8]) -> Result<Self, SignatureError> {
        let bytes =
            PointBytes::try_from(bytes).map_err(|_| SignatureError::InvalidPublicKeyBytes)?;
        Self::from_bytes(&bytes)
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VerifyingKey")
            .field(&self.compressed.0)
            .finish()
    }
}
