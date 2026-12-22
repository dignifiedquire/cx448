//! Ed448 signatures of RFC 8032.
//!
//! The functions follow `per_curve/eddsa.tmpl.c` of libdecaf, instantiated for
//! `ed448goldilocks`, and keep their names.

#![allow(
    clippy::must_use_candidate,
    clippy::return_self_not_must_use,
    reason = "the functions keep the shape of libdecaf"
)]
#![cfg_attr(
    not(feature = "hazmat"),
    allow(unreachable_pub, reason = "the hazmat feature exports the items")
)]
#![cfg_attr(
    not(any(feature = "hazmat", test)),
    allow(dead_code, reason = "the public types do not use every function")
)]

use core::{error::Error, fmt};

use shake::{
    Shake256,
    digest::{ExtendableOutputReset, Update, XofReader},
};
use subtle::ConstantTimeEq;

use crate::{
    point::{
        DECAF_EDDSA_448_PRIVATE_BYTES, DECAF_EDDSA_448_PUBLIC_BYTES, EddsaPoint, Point,
        Precomputed, XPrivateKey, decaf_bzero,
    },
    scalar::{SCALAR_SER_BYTES, Scalar},
};

/// The bytes of a signature.
pub(crate) const DECAF_EDDSA_448_SIGNATURE_BYTES: usize =
    DECAF_EDDSA_448_PUBLIC_BYTES + DECAF_EDDSA_448_PRIVATE_BYTES;

/// The factor an encoded point is multiplied by, `eddsa_encode_ratio` of libdecaf.
const EDDSA_ENCODE_RATIO: u32 = 4;

/// The factor a decoded point is multiplied by.
const EDDSA_DECODE_RATIO: u32 = 4 / EDDSA_ENCODE_RATIO;

/// The cofactor of the curve, RFC 7748, section 4.2.
const COFACTOR: u8 = 4;

/// The bytes of a prehashed message, RFC 8032, section 5.2.
pub(crate) const EDDSA_PREHASH_BYTES: usize = 64;

/// The prefix of `dom4`, RFC 8032, section 2.
const DOM_S: &[u8] = b"SigEd448";

/// The two modes of RFC 8032, section 5.2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// The message is signed as it is.
    Ed448,
    /// The message is the 64 bytes of SHAKE256 output of the message to sign.
    Ed448ph,
}

/// Errors which may occur while processing signatures and keypairs.
///
/// This error may arise due to:
///
/// * Being given bytes with a length different to what was expected.
///
/// * A problem decompressing `R`, a curve point, in the `Signature`, or the curve point for
///   a `VerifyingKey`.
///
/// * A problem with the format of `s`, a scalar, in the `Signature`. This is raised if the
///   scalar is not reduced.
///
/// * Failure of a signature to satisfy the verification equation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SignatureError {
    /// An Ed448 signature can only take up to 255 octets of context.
    PrehashedContextLength,
    /// A mismatched (public, secret) key pair.
    MismatchedPublicKey,
    /// The bytes are not a valid encoding of a `VerifyingKey`.
    InvalidPublicKeyBytes,
    /// The scalar `s` of the signature is not reduced.
    InvalidSignatureSComponent,
    /// The point `R` of the signature could not be decompressed.
    InvalidSignatureRComponent,
    /// An error in the length of bytes handed to a `Signature` constructor.
    InvalidSignatureLength,
    /// An error in the length of bytes handed to a `SigningKey` constructor.
    InvalidSecretKeyLength,
    /// The verification equation wasn't satisfied.
    Verify,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PrehashedContextLength => "prehashed context length is invalid",
            Self::MismatchedPublicKey => "public key does not belong to the private key",
            Self::InvalidPublicKeyBytes => "public key bytes are invalid",
            Self::InvalidSignatureSComponent => "signature S component is invalid",
            Self::InvalidSignatureRComponent => "signature R component is invalid",
            Self::InvalidSignatureLength => "signature length is invalid",
            Self::InvalidSecretKeyLength => "secret key length is invalid",
            Self::Verify => "signature verification failed",
        })
    }
}

impl Error for SignatureError {}

/// An Ed448 private key: the seed that the secret scalar and the nonce prefix come from.
#[allow(missing_copy_implementations, reason = "it holds a private key")]
#[derive(Clone)]
pub struct PrivateKey(pub(crate) [u8; DECAF_EDDSA_448_PRIVATE_BYTES]);

impl PrivateKey {
    /// Returns a reference to the bytes of the private key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; DECAF_EDDSA_448_PRIVATE_BYTES] {
        &self.0
    }
}

impl From<[u8; DECAF_EDDSA_448_PRIVATE_BYTES]> for PrivateKey {
    fn from(bytes: [u8; DECAF_EDDSA_448_PRIVATE_BYTES]) -> Self {
        Self(bytes)
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for PrivateKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey").finish_non_exhaustive()
    }
}

/// An Ed448 signature: the encoded point `R` and the encoded scalar `S`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Signature {
    /// The encoded point `R`.
    pub(crate) r: EddsaPoint,
    /// The encoded scalar `S`, whose last byte is zero.
    pub(crate) s: [u8; DECAF_EDDSA_448_PRIVATE_BYTES],
}

impl Signature {
    /// Returns the signature with the given bytes.
    pub fn from_bytes(bytes: &[u8; DECAF_EDDSA_448_SIGNATURE_BYTES]) -> Self {
        let mut signature = Self {
            r: EddsaPoint([0; DECAF_EDDSA_448_PUBLIC_BYTES]),
            s: [0; DECAF_EDDSA_448_PRIVATE_BYTES],
        };
        let (r, s) = bytes.split_at(DECAF_EDDSA_448_PUBLIC_BYTES);
        signature.r.0.copy_from_slice(r);
        signature.s.copy_from_slice(s);
        signature
    }

    /// Returns the bytes of the signature.
    pub fn to_bytes(self) -> [u8; DECAF_EDDSA_448_SIGNATURE_BYTES] {
        let mut bytes = [0; DECAF_EDDSA_448_SIGNATURE_BYTES];
        let (r, s) = bytes.split_at_mut(DECAF_EDDSA_448_PUBLIC_BYTES);
        r.copy_from_slice(&self.r.0);
        s.copy_from_slice(&self.s);
        bytes
    }
}

/// A private key and its public key.
#[allow(missing_copy_implementations, reason = "it holds a private key")]
#[derive(Clone, Debug)]
pub struct Keypair {
    privkey: PrivateKey,
    pubkey: EddsaPoint,
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for Keypair {
    fn zeroize(&mut self) {
        self.privkey.0.zeroize();
        self.pubkey.0.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl Drop for Keypair {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::ZeroizeOnDrop for Keypair {}

fn clamp(secret_scalar_ser: &mut [u8; DECAF_EDDSA_448_PRIVATE_BYTES]) {
    secret_scalar_ser[0] &= COFACTOR.wrapping_neg();
    // The field fills its bytes, so the top byte is cleared.
    secret_scalar_ser[DECAF_EDDSA_448_PRIVATE_BYTES - 1] = 0;
    secret_scalar_ser[DECAF_EDDSA_448_PRIVATE_BYTES - 2] |= 0x80;
}

/// Returns `len` bytes of the hash of `input`.
fn hash_hash<const N: usize>(input: &[u8]) -> [u8; N] {
    let mut hash = Shake256::default();
    hash.update(input);
    hash_final(&mut hash)
}

/// Returns `N` bytes of `hash`.
fn hash_final<const N: usize>(hash: &mut Shake256) -> [u8; N] {
    let mut out = [0; N];
    hash.finalize_xof_reset().read(&mut out);
    out
}

fn hash_init_with_dom(mode: Mode, context: &[u8]) -> Result<Shake256, SignatureError> {
    let context_len =
        u8::try_from(context.len()).map_err(|_| SignatureError::PrehashedContextLength)?;
    Ok(hash_init_with_dom_len(mode, context, context_len))
}

/// Returns the hash state after `dom4` for a context whose length is `context_len`.
fn hash_init_with_dom_len(mode: Mode, context: &[u8], context_len: u8) -> Shake256 {
    let mut hash = Shake256::default();

    let phflag = match mode {
        Mode::Ed448 => 0,
        Mode::Ed448ph => 1,
    };
    let dom = [phflag, context_len];
    hash.update(DOM_S);
    hash.update(&dom);
    if context_len > 0 {
        hash.update(context);
    }
    hash
}

/// Returns the hash state to feed a message to before [`decaf_ed448_sign_prehash`].
pub fn decaf_ed448_prehash_init() -> Shake256 {
    Shake256::default()
}

/// Returns the X448 private key of an Ed448 private key.
pub fn decaf_ed448_convert_private_key_to_x448(ed: &PrivateKey) -> XPrivateKey {
    // pass the private key through hash_hash function
    // and keep the first DECAF_X448_PRIVATE_BYTES bytes
    XPrivateKey(hash_hash(&ed.0))
}

/// Returns the public key of `privkey`.
pub fn decaf_ed448_derive_public_key(privkey: &PrivateKey) -> EddsaPoint {
    derive_public_key_and_point(privkey).0
}

/// Returns the public key of `privkey`, and the point that
/// [`Point::point_decode_like_eddsa_and_mul_by_ratio`] decodes it to.
///
/// libdecaf has no such function. Its `eddsa.tmpl.h` documents that encoding multiplies by
/// `EDDSA_ENCODE_RATIO` and decoding by `EDDSA_DECODE_RATIO`, so the decoded point is the
/// product of the two ratios times the encoded one.
pub fn derive_public_key_and_point(privkey: &PrivateKey) -> (EddsaPoint, Point) {
    // only this much used for keygen
    let mut secret_scalar_ser: [u8; DECAF_EDDSA_448_PRIVATE_BYTES] = hash_hash(&privkey.0);
    clamp(&mut secret_scalar_ser);

    let mut secret_scalar = Scalar::decode_long(&secret_scalar_ser);
    decaf_bzero!(secret_scalar_ser);

    // Since we are going to mul_by_cofactor during encoding, divide by it here.
    let mut c = 1;
    while c < EDDSA_ENCODE_RATIO {
        secret_scalar = secret_scalar.halve();
        c <<= 1;
    }

    let mut p = Point::precomputed_scalarmul(&Precomputed::BASE, &secret_scalar);

    let pubkey = p.point_mul_by_ratio_and_encode_like_eddsa();

    let mut point = p;
    let mut c = 1;
    while c < EDDSA_ENCODE_RATIO * EDDSA_DECODE_RATIO {
        point = point.point_double();
        c <<= 1;
    }

    decaf_bzero!(secret_scalar, p);
    (pubkey, point)
}

fn decaf_ed448_sign_internal(
    privkey: &PrivateKey,
    pubkey: &EddsaPoint,
    message: &[u8],
    mode: Mode,
    context: &[u8],
) -> Result<Signature, SignatureError> {
    // The context is checked first, so that no secret is live when it is refused.
    let dom = hash_init_with_dom(mode, context)?;
    Ok(sign_with_dom(privkey, pubkey, message, dom))
}

/// Returns the signature of `message` with the hash state `dom`, which has absorbed `dom4`.
fn sign_with_dom(
    privkey: &PrivateKey,
    pubkey: &EddsaPoint,
    message: &[u8],
    dom: Shake256,
) -> Signature {
    // Schedule the secret key
    let mut expanded: [u8; 2 * DECAF_EDDSA_448_PRIVATE_BYTES] = hash_hash(&privkey.0);
    let (secret_scalar_ser, seed) = expanded.split_at(DECAF_EDDSA_448_PRIVATE_BYTES);
    let mut clamped = [0; DECAF_EDDSA_448_PRIVATE_BYTES];
    clamped.copy_from_slice(secret_scalar_ser);
    clamp(&mut clamped);
    let mut secret_scalar = Scalar::decode_long(&clamped);
    decaf_bzero!(clamped);

    // Hash to create the nonce
    let mut hash = dom.clone();
    hash.update(seed);
    hash.update(message);
    decaf_bzero!(expanded);

    // Decode the nonce
    let mut nonce: [u8; 2 * DECAF_EDDSA_448_PRIVATE_BYTES] = hash_final(&mut hash);
    let mut nonce_scalar = Scalar::decode_long(&nonce);
    decaf_bzero!(nonce);

    // Scalarmul to create the nonce-point
    let mut nonce_scalar_2 = nonce_scalar.halve();
    let mut c = 2;
    while c < EDDSA_ENCODE_RATIO {
        nonce_scalar_2 = nonce_scalar_2.halve();
        c <<= 1;
    }

    let mut p = Point::precomputed_scalarmul(&Precomputed::BASE, &nonce_scalar_2);
    let nonce_point = p.point_mul_by_ratio_and_encode_like_eddsa();
    decaf_bzero!(p, nonce_scalar_2);

    // Compute the challenge
    let mut hash = dom;
    hash.update(&nonce_point.0);
    hash.update(&pubkey.0);
    hash.update(message);
    let mut challenge: [u8; 2 * DECAF_EDDSA_448_PRIVATE_BYTES] = hash_final(&mut hash);
    let mut challenge_scalar = Scalar::decode_long(&challenge);
    decaf_bzero!(challenge);

    challenge_scalar = challenge_scalar.mul(&secret_scalar);
    challenge_scalar = challenge_scalar.add(&nonce_scalar);

    let mut s = [0; DECAF_EDDSA_448_PRIVATE_BYTES];
    s[..SCALAR_SER_BYTES].copy_from_slice(&challenge_scalar.encode());

    decaf_bzero!(secret_scalar, nonce_scalar, challenge_scalar);
    Signature { r: nonce_point, s }
}

/// Returns the signature of `message` under `privkey`, whose public key is `pubkey`.
///
/// # Errors
///
/// If `pubkey` is not the public key of `privkey`, or `context` is longer than 255 bytes.
pub fn decaf_ed448_sign(
    privkey: &PrivateKey,
    pubkey: &EddsaPoint,
    message: &[u8],
    mode: Mode,
    context: &[u8],
) -> Result<Signature, SignatureError> {
    let rederived_pubkey = decaf_ed448_derive_public_key(privkey);
    if !bool::from(rederived_pubkey.0.ct_eq(&pubkey.0)) {
        return Err(SignatureError::MismatchedPublicKey);
    }
    decaf_ed448_sign_internal(privkey, &rederived_pubkey, message, mode, context)
}

/// Returns the signature of the message fed to `hash` under `privkey`.
///
/// # Errors
///
/// If `pubkey` is not the public key of `privkey`, or `context` is longer than 255 bytes.
pub fn decaf_ed448_sign_prehash(
    privkey: &PrivateKey,
    pubkey: &EddsaPoint,
    hash: &Shake256,
    context: &[u8],
) -> Result<Signature, SignatureError> {
    let rederived_pubkey = decaf_ed448_derive_public_key(privkey);
    if !bool::from(rederived_pubkey.0.ct_eq(&pubkey.0)) {
        return Err(SignatureError::MismatchedPublicKey);
    }

    let mut hash_output: [u8; EDDSA_PREHASH_BYTES] = hash_final(&mut hash.clone());
    let signature = decaf_ed448_sign_internal(
        privkey,
        &rederived_pubkey,
        &hash_output,
        Mode::Ed448ph,
        context,
    );
    decaf_bzero!(hash_output);
    signature
}

impl Keypair {
    /// Returns the private key.
    pub(crate) fn private_key(&self) -> &PrivateKey {
        &self.privkey
    }

    /// Returns the public key.
    pub fn public_key(&self) -> &EddsaPoint {
        &self.pubkey
    }

    /// Returns the key pair of `privkey`.
    pub fn decaf_ed448_derive_keypair(privkey: &PrivateKey) -> Self {
        Self::derive_with_point(privkey).0
    }

    /// Returns the key pair of `privkey`, and the point its public key decodes to.
    pub(crate) fn derive_with_point(privkey: &PrivateKey) -> (Self, Point) {
        let (pubkey, point) = derive_public_key_and_point(privkey);
        let keypair = Self {
            privkey: privkey.clone(),
            pubkey,
        };
        (keypair, point)
    }

    /// Returns the public key.
    pub fn decaf_ed448_keypair_extract_public_key(&self) -> EddsaPoint {
        self.pubkey
    }

    /// Returns the private key.
    pub fn decaf_ed448_keypair_extract_private_key(&self) -> PrivateKey {
        self.privkey.clone()
    }

    /// Returns the signature of `message` in the mode Ed448 with an empty context.
    pub(crate) fn sign_without_context(&self, message: &[u8]) -> Signature {
        let dom = hash_init_with_dom_len(Mode::Ed448, &[], 0);
        sign_with_dom(&self.privkey, &self.pubkey, message, dom)
    }

    /// Returns the signature of `message`.
    ///
    /// # Errors
    ///
    /// If `context` is longer than 255 bytes.
    pub fn decaf_ed448_keypair_sign(
        &self,
        message: &[u8],
        mode: Mode,
        context: &[u8],
    ) -> Result<Signature, SignatureError> {
        decaf_ed448_sign_internal(&self.privkey, &self.pubkey, message, mode, context)
    }

    /// Returns the signature of the message fed to `hash`.
    ///
    /// # Errors
    ///
    /// If `context` is longer than 255 bytes.
    pub fn decaf_ed448_keypair_sign_prehash(
        &self,
        hash: &Shake256,
        context: &[u8],
    ) -> Result<Signature, SignatureError> {
        let mut hash_output: [u8; EDDSA_PREHASH_BYTES] = hash_final(&mut hash.clone());
        let signature = decaf_ed448_sign_internal(
            &self.privkey,
            &self.pubkey,
            &hash_output,
            Mode::Ed448ph,
            context,
        );
        decaf_bzero!(hash_output);
        signature
    }
}

/// Verifies `signature` on `message` under `pubkey`. The time depends on all inputs.
///
/// # Errors
///
/// If the signature does not verify.
pub fn decaf_ed448_verify(
    signature: &Signature,
    pubkey: &EddsaPoint,
    message: &[u8],
    mode: Mode,
    context: &[u8],
) -> Result<(), SignatureError> {
    let pk_point = Point::point_decode_like_eddsa_and_mul_by_ratio(pubkey);
    let Some(pk_point) = Option::<Point>::from(pk_point) else {
        return Err(SignatureError::InvalidPublicKeyBytes);
    };
    verify_decoded(signature, pubkey, &pk_point, message, mode, context)
}

/// Verifies as [`decaf_ed448_verify`], with `pk_point` the point that `pubkey` decodes to.
///
/// libdecaf has no such function. It saves the decoding of a key that verifies more than once.
///
/// # Errors
///
/// If the signature does not verify, or `context` is longer than 255 bytes.
pub(crate) fn verify_decoded(
    signature: &Signature,
    pubkey: &EddsaPoint,
    pk_point: &Point,
    message: &[u8],
    mode: Mode,
    context: &[u8],
) -> Result<(), SignatureError> {
    let r_point = Point::point_decode_like_eddsa_and_mul_by_ratio(&signature.r);
    let Some(r_point) = Option::<Point>::from(r_point) else {
        return Err(SignatureError::InvalidSignatureRComponent);
    };

    // Compute the challenge
    let mut hash = hash_init_with_dom(mode, context)?;
    hash.update(&signature.r.0);
    hash.update(&pubkey.0);
    hash.update(message);
    let challenge: [u8; 2 * DECAF_EDDSA_448_PRIVATE_BYTES] = hash_final(&mut hash);
    let challenge_scalar = Scalar::decode_long(&challenge);
    let challenge_scalar = Scalar::ZERO.sub(&challenge_scalar);

    let (response, rest) = signature.s.split_at(SCALAR_SER_BYTES);
    let mut response_bytes = [0; SCALAR_SER_BYTES];
    response_bytes.copy_from_slice(response);
    let Some(mut response_scalar) = Option::<Scalar>::from(Scalar::decode(&response_bytes)) else {
        return Err(SignatureError::InvalidSignatureSComponent);
    };

    if rest.iter().any(|byte| *byte != 0x00) {
        return Err(SignatureError::InvalidSignatureSComponent);
    }

    let mut c = 1;
    while c < EDDSA_DECODE_RATIO {
        response_scalar = response_scalar.add(&response_scalar);
        c <<= 1;
    }

    // -c(x(P)) + (cx + k)G = kG
    let is_valid = Point::base_double_scalarmul_eq_non_secret(
        &response_scalar,
        pk_point,
        &challenge_scalar,
        &r_point,
    );
    if is_valid {
        Ok(())
    } else {
        Err(SignatureError::Verify)
    }
}

/// Verifies `signature` on the message fed to `hash` under `pubkey`.
///
/// # Errors
///
/// If the signature does not verify.
pub fn decaf_ed448_verify_prehash(
    signature: &Signature,
    pubkey: &EddsaPoint,
    hash: &Shake256,
    context: &[u8],
) -> Result<(), SignatureError> {
    let hash_output: [u8; EDDSA_PREHASH_BYTES] = hash_final(&mut hash.clone());
    decaf_ed448_verify(signature, pubkey, &hash_output, Mode::Ed448ph, context)
}

/// Verifies as [`decaf_ed448_verify_prehash`], with `pk_point` the point that `pubkey`
/// decodes to.
///
/// # Errors
///
/// If the signature does not verify, or `context` is longer than 255 bytes.
pub(crate) fn verify_prehash_decoded(
    signature: &Signature,
    pubkey: &EddsaPoint,
    pk_point: &Point,
    hash: &Shake256,
    context: &[u8],
) -> Result<(), SignatureError> {
    let hash_output: [u8; EDDSA_PREHASH_BYTES] = hash_final(&mut hash.clone());
    verify_decoded(
        signature,
        pubkey,
        pk_point,
        &hash_output,
        Mode::Ed448ph,
        context,
    )
}

#[cfg(test)]
mod tests;
