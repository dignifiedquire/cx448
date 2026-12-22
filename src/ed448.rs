//! Ed448 keys and signatures of RFC 8032.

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

/// The bytes of an Ed448 private key.
pub type SecretKey = [u8; 57];

/// The bytes of an Ed448 signature.
pub type SignatureBytes = [u8; 114];

/// An Ed448 signature.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Signature(eddsa::Signature);

impl Signature {
    /// The bytes of a signature.
    pub const BYTE_SIZE: usize = 114;

    /// Returns the signature with the given bytes.
    #[must_use]
    pub fn from_bytes(bytes: &SignatureBytes) -> Self {
        Self(eddsa::Signature::from_bytes(bytes))
    }

    /// Returns the bytes of the signature.
    #[must_use]
    pub fn to_bytes(&self) -> SignatureBytes {
        self.0.to_bytes()
    }

    /// Returns the first half of the signature, the encoded point `R`.
    #[must_use]
    pub fn r_bytes(&self) -> &[u8; 57] {
        &self.0.r.0
    }

    /// Returns the second half of the signature, the encoded scalar `S`.
    #[must_use]
    pub fn s_bytes(&self) -> &[u8; 57] {
        &self.0.s
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = SignatureError;

    fn try_from(bytes: &[u8]) -> Result<Self, SignatureError> {
        SignatureBytes::try_from(bytes)
            .map(|bytes| Self::from_bytes(&bytes))
            .map_err(|_| SignatureError::InvalidSignatureLength)
    }
}

impl From<SignatureBytes> for Signature {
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

/// An Ed448 private key together with its public key.
#[derive(Clone)]
pub struct SigningKey {
    keypair: Keypair,
    verifying_key: VerifyingKey,
}

impl SigningKey {
    /// Returns the signing key with the given secret key.
    #[must_use]
    pub fn from_bytes(secret_key: &SecretKey) -> Self {
        Self::from(secret_key)
    }

    /// Returns the bytes of the private key.
    #[must_use]
    pub fn to_bytes(&self) -> SecretKey {
        *self.keypair.private_key().as_bytes()
    }

    /// Returns the bytes of the private key.
    #[must_use]
    pub fn as_bytes(&self) -> &SecretKey {
        self.keypair.private_key().as_bytes()
    }

    /// Returns the public key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    /// Returns the signature of `message` with an empty context, the "Ed448" mode.
    #[must_use]
    pub fn sign_raw(&self, message: &[u8]) -> Signature {
        Signature(self.keypair.sign_without_context(message))
    }

    /// Returns the signature of `message` with `context`, the "Ed448" mode.
    ///
    /// # Errors
    ///
    /// If `context` is longer than 255 bytes.
    pub fn sign_ctx(&self, context: &[u8], message: &[u8]) -> Result<Signature, SignatureError> {
        self.keypair
            .decaf_ed448_keypair_sign(message, Mode::Ed448, context)
            .map(Signature)
    }

    /// Returns the signature of the message that `prehash` has absorbed, with `context`, the
    /// "Ed448ph" mode.
    ///
    /// # Errors
    ///
    /// If `context` is longer than 255 bytes.
    pub fn sign_prehashed(
        &self,
        context: &[u8],
        prehash: &Shake256,
    ) -> Result<Signature, SignatureError> {
        self.keypair
            .decaf_ed448_keypair_sign_prehash(prehash, context)
            .map(Signature)
    }

    /// Returns the signature of a message whose 64 bytes of SHAKE256 output are
    /// `prehashed_message`, with `context`, the "Ed448ph" mode.
    ///
    /// # Errors
    ///
    /// If `context` is longer than 255 bytes.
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
    fn from(secret: SecretKey) -> Self {
        Self::from(&secret)
    }
}

impl From<&SecretKey> for SigningKey {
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
// Invariant: `point` is the decoding of `compressed`.
#[derive(Clone, Copy)]
pub struct VerifyingKey {
    compressed: EddsaPoint,
    point: Point,
}

impl VerifyingKey {
    /// Returns the public key with the given bytes.
    ///
    /// # Errors
    ///
    /// If the bytes do not encode a point of the curve, or encode one of its four points of
    /// low order. RFC 8032 decodes those four, and under each of them the all-zero signature
    /// verifies every message.
    pub fn from_bytes(bytes: &PointBytes) -> Result<Self, SignatureError> {
        let compressed = EddsaPoint(*bytes);
        let point = Point::point_decode_like_eddsa_and_mul_by_ratio(&compressed);
        Option::<Point>::from(point)
            // Decoding multiplies by the cofactor, so a point of low order gives the identity.
            .filter(|point| !bool::from(point.point_eq(&Point::IDENTITY)))
            .map(|point| Self { compressed, point })
            .ok_or(SignatureError::InvalidPublicKeyBytes)
    }

    /// Returns the bytes of the public key.
    #[must_use]
    pub fn to_bytes(&self) -> PointBytes {
        self.compressed.0
    }

    /// Returns the bytes of the public key.
    #[must_use]
    pub fn as_bytes(&self) -> &PointBytes {
        &self.compressed.0
    }

    /// Verifies `signature` on `message` with an empty context, the "Ed448" mode.
    ///
    /// The time depends on all inputs, which are public.
    ///
    /// # Errors
    ///
    /// If the signature does not verify.
    pub fn verify_raw(&self, message: &[u8], signature: &Signature) -> Result<(), SignatureError> {
        self.verify_ctx(&[], message, signature)
    }

    /// Verifies `signature` on `message` with `context`, the "Ed448" mode.
    ///
    /// The time depends on all inputs, which are public.
    ///
    /// # Errors
    ///
    /// If the signature does not verify.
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

    /// Verifies `signature` on the message that `prehash` has absorbed, with `context`, the
    /// "Ed448ph" mode.
    ///
    /// The time depends on all inputs, which are public.
    ///
    /// # Errors
    ///
    /// If the signature does not verify.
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

    /// Verifies `signature` on a message whose 64 bytes of SHAKE256 output are
    /// `prehashed_message`, with `context`, the "Ed448ph" mode.
    ///
    /// The time depends on all inputs, which are public.
    ///
    /// # Errors
    ///
    /// If the signature does not verify.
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
