//! Ed448 keys and signatures of RFC 8032.

use core::{
    error::Error,
    fmt::{self, Display, Formatter},
    hash::{Hash, Hasher},
};

use shake::Shake256;
use subtle::{Choice, ConstantTimeEq};

use crate::{
    eddsa::{EDDSA_PREHASH_BYTES, Keypair, Mode, decaf_ed448_verify, decaf_ed448_verify_prehash},
    point::Point,
};

/// The bytes of an Ed448 private key.
pub type SecretKey = [u8; 57];

/// The bytes of an Ed448 private key.
pub type EdwardsScalarBytes = SecretKey;

/// The bytes of an encoded point of Ed448.
pub type PointBytes = [u8; 57];

/// The bytes of an Ed448 signature.
pub type SignatureBytes = [u8; 114];

/// The reasons signing or verification fails.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SigningError {
    /// The context is longer than 255 bytes.
    PrehashedContextLength,
    /// The bytes do not encode a public key.
    InvalidPublicKeyBytes,
    /// The second half of the signature is not a reduced scalar.
    InvalidSignatureSComponent,
    /// The first half of the signature does not encode a point.
    InvalidSignatureRComponent,
    /// The signature does not have 114 bytes.
    InvalidSignatureLength,
    /// The signature does not belong to the message and the key.
    Verify,
}

impl Display for SigningError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PrehashedContextLength => "prehashed context length is invalid",
            Self::InvalidPublicKeyBytes => "public key bytes are invalid",
            Self::InvalidSignatureSComponent => "signature S component is invalid",
            Self::InvalidSignatureRComponent => "signature R component is invalid",
            Self::InvalidSignatureLength => "signature length is invalid",
            Self::Verify => "signature verification failed",
        })
    }
}

impl Error for SigningError {}

/// An Ed448 signature.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Signature(SignatureBytes);

impl Signature {
    /// The bytes of a signature.
    pub const BYTE_SIZE: usize = 114;

    /// Returns the signature with the given bytes.
    #[must_use]
    pub fn from_bytes(bytes: &SignatureBytes) -> Self {
        Self(*bytes)
    }

    /// Returns the bytes of the signature.
    #[must_use]
    pub fn to_bytes(&self) -> SignatureBytes {
        self.0
    }

    /// Returns the first half of the signature, the encoded point `R`.
    #[must_use]
    pub fn r_bytes(&self) -> &[u8; 57] {
        let (r, _) = self.0.split_first_chunk::<57>().unwrap_or((&[0; 57], &[]));
        r
    }

    /// Returns the second half of the signature, the encoded scalar `S`.
    #[must_use]
    pub fn s_bytes(&self) -> &[u8; 57] {
        let (_, s) = self.0.split_last_chunk::<57>().unwrap_or((&[], &[0; 57]));
        s
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = SigningError;

    fn try_from(bytes: &[u8]) -> Result<Self, SigningError> {
        SignatureBytes::try_from(bytes)
            .map(Self)
            .map_err(|_| SigningError::InvalidSignatureLength)
    }
}

impl From<SignatureBytes> for Signature {
    fn from(bytes: SignatureBytes) -> Self {
        Self(bytes)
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
    secret: SecretKey,
    keypair: Keypair,
}

impl SigningKey {
    /// Returns a signing key drawn from `rng`.
    #[cfg(feature = "rand_core")]
    pub fn generate_from_rng<R: rand_core::CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut secret = [0; 57];
        rng.fill_bytes(&mut secret);
        Self::from(&secret)
    }

    /// Returns the bytes of the private key.
    #[must_use]
    pub fn to_bytes(&self) -> SecretKey {
        self.secret
    }

    /// Returns the bytes of the private key.
    #[must_use]
    pub fn as_bytes(&self) -> &SecretKey {
        &self.secret
    }

    /// Returns the public key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.keypair.decaf_ed448_keypair_extract_public_key())
    }

    /// Returns the signature of `message` with an empty context, the "Ed448" mode.
    #[must_use]
    pub fn sign_raw(&self, message: &[u8]) -> Signature {
        // An empty context is never too long.
        self.sign_ctx(&[], message).unwrap_or(Signature([0; 114]))
    }

    /// Returns the signature of `message` with `context`, the "Ed448" mode.
    ///
    /// # Errors
    ///
    /// If `context` is longer than 255 bytes.
    pub fn sign_ctx(&self, context: &[u8], message: &[u8]) -> Result<Signature, SigningError> {
        self.keypair
            .decaf_ed448_keypair_sign(message, Mode::Ed448, context)
            .map(Signature)
            .map_err(|_| SigningError::PrehashedContextLength)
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
    ) -> Result<Signature, SigningError> {
        self.keypair
            .decaf_ed448_keypair_sign_prehash(prehash, context)
            .map(Signature)
            .map_err(|_| SigningError::PrehashedContextLength)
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
    ) -> Result<Signature, SigningError> {
        self.keypair
            .decaf_ed448_keypair_sign(prehashed_message, Mode::Ed448ph, context)
            .map(Signature)
            .map_err(|_| SigningError::PrehashedContextLength)
    }
}

impl From<SecretKey> for SigningKey {
    fn from(secret: SecretKey) -> Self {
        Self::from(&secret)
    }
}

impl From<&SecretKey> for SigningKey {
    fn from(secret: &SecretKey) -> Self {
        Self {
            secret: *secret,
            keypair: Keypair::decaf_ed448_derive_keypair(secret),
        }
    }
}

impl TryFrom<&[u8]> for SigningKey {
    type Error = SigningError;

    fn try_from(bytes: &[u8]) -> Result<Self, SigningError> {
        SecretKey::try_from(bytes)
            .map(Self::from)
            .map_err(|_| SigningError::InvalidPublicKeyBytes)
    }
}

impl ConstantTimeEq for SigningKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.secret.ct_eq(&other.secret)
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
        self.secret.zeroize();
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
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct VerifyingKey(PointBytes);

impl VerifyingKey {
    /// Returns the public key with the given bytes.
    ///
    /// # Errors
    ///
    /// If the bytes do not encode a point of the curve.
    pub fn from_bytes(bytes: &PointBytes) -> Result<Self, SigningError> {
        let (_, is_valid) = Point::point_decode_like_eddsa_and_mul_by_ratio(bytes);
        if bool::from(is_valid) {
            Ok(Self(*bytes))
        } else {
            Err(SigningError::InvalidPublicKeyBytes)
        }
    }

    /// Returns the bytes of the public key.
    #[must_use]
    pub fn to_bytes(&self) -> PointBytes {
        self.0
    }

    /// Returns the bytes of the public key.
    #[must_use]
    pub fn as_bytes(&self) -> &PointBytes {
        &self.0
    }

    /// Verifies `signature` on `message` with an empty context, the "Ed448" mode.
    ///
    /// The time depends on all inputs, which are public.
    ///
    /// # Errors
    ///
    /// If the signature does not verify.
    pub fn verify_raw(&self, signature: &Signature, message: &[u8]) -> Result<(), SigningError> {
        self.verify_ctx(signature, &[], message)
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
        signature: &Signature,
        context: &[u8],
        message: &[u8],
    ) -> Result<(), SigningError> {
        decaf_ed448_verify(&signature.0, &self.0, message, Mode::Ed448, context)
            .map_err(|_| SigningError::Verify)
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
        signature: &Signature,
        context: &[u8],
        prehash: &Shake256,
    ) -> Result<(), SigningError> {
        decaf_ed448_verify_prehash(&signature.0, &self.0, prehash, context)
            .map_err(|_| SigningError::Verify)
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
        signature: &Signature,
        context: &[u8],
        prehashed_message: &[u8; EDDSA_PREHASH_BYTES],
    ) -> Result<(), SigningError> {
        decaf_ed448_verify(
            &signature.0,
            &self.0,
            prehashed_message,
            Mode::Ed448ph,
            context,
        )
        .map_err(|_| SigningError::Verify)
    }
}

impl AsRef<[u8]> for VerifyingKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Hash for VerifyingKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl TryFrom<&[u8]> for VerifyingKey {
    type Error = SigningError;

    fn try_from(bytes: &[u8]) -> Result<Self, SigningError> {
        let bytes = PointBytes::try_from(bytes).map_err(|_| SigningError::InvalidPublicKeyBytes)?;
        Self::from_bytes(&bytes)
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VerifyingKey").field(&self.0).finish()
    }
}
