//! Ed448 signatures of RFC 8032.
//!
//! The functions follow `per_curve/eddsa.tmpl.c` of libdecaf (Copyright (c) 2015-2016
//! Cryptography Research, Inc., MIT License), instantiated for `ed448goldilocks`, and keep
//! their names.

use core::fmt;

use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use subtle::ConstantTimeEq;

use crate::{
    point::{
        DECAF_EDDSA_448_PRIVATE_BYTES, DECAF_EDDSA_448_PUBLIC_BYTES, Point, Precomputed,
        X_PRIVATE_BYTES,
    },
    scalar::{SCALAR_SER_BYTES, Scalar},
};

/// The bytes of a signature.
pub const DECAF_EDDSA_448_SIGNATURE_BYTES: usize =
    DECAF_EDDSA_448_PUBLIC_BYTES + DECAF_EDDSA_448_PRIVATE_BYTES;

/// The factor an encoded point is multiplied by.
const EDDSA_ENCODE_RATIO: u32 = 4;

/// The factor a decoded point is multiplied by.
const EDDSA_DECODE_RATIO: u32 = 4 / EDDSA_ENCODE_RATIO;

/// The cofactor of the curve.
const COFACTOR: u8 = 4;

/// The bytes of a prehashed message.
pub const EDDSA_PREHASH_BYTES: usize = 64;

/// The domain separator of the hash.
const DOM_S: &[u8] = b"SigEd448";

/// The two modes of RFC 8032, section 5.2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// The message is signed as it is.
    Ed448,
    /// The message is the 64 bytes of SHAKE256 output of the message to sign.
    Ed448ph,
}

/// The reasons signing or verification fails.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SigningError {
    /// The context is longer than 255 bytes.
    PrehashedContextLength,
    /// The public key does not belong to the private key.
    MismatchedPublicKey,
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

impl fmt::Display for SigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PrehashedContextLength => "prehashed context length is invalid",
            Self::MismatchedPublicKey => "public key does not belong to the private key",
            Self::InvalidPublicKeyBytes => "public key bytes are invalid",
            Self::InvalidSignatureSComponent => "signature S component is invalid",
            Self::InvalidSignatureRComponent => "signature R component is invalid",
            Self::InvalidSignatureLength => "signature length is invalid",
            Self::Verify => "signature verification failed",
        })
    }
}

impl core::error::Error for SigningError {}

/// A private key and its public key.
#[allow(missing_copy_implementations, reason = "it holds a private key")]
#[derive(Clone, Debug)]
pub struct Keypair {
    privkey: [u8; DECAF_EDDSA_448_PRIVATE_BYTES],
    pubkey: [u8; DECAF_EDDSA_448_PUBLIC_BYTES],
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for Keypair {
    fn zeroize(&mut self) {
        self.privkey.zeroize();
        self.pubkey.zeroize();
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

/// Clears a buffer that held key material.
#[cfg_attr(
    not(feature = "zeroize"),
    allow(unused_variables, clippy::needless_pass_by_ref_mut)
)]
fn decaf_bzero(buffer: &mut [u8]) {
    #[cfg(feature = "zeroize")]
    zeroize::Zeroize::zeroize(buffer);
}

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
    hash_final(hash)
}

/// Returns `N` bytes of `hash`.
fn hash_final<const N: usize>(hash: Shake256) -> [u8; N] {
    let mut out = [0; N];
    hash.finalize_xof().read(&mut out);
    out
}

fn hash_init_with_dom(mode: Mode, context: &[u8]) -> Result<Shake256, SigningError> {
    let context_len = u8::try_from(context.len()).map_err(|_| SigningError::PrehashedContextLength)?;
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
    Ok(hash)
}

/// Returns the hash state to feed a message to before [`decaf_ed448_sign_prehash`].
pub fn decaf_ed448_prehash_init() -> Shake256 {
    Shake256::default()
}

/// Returns the X448 private key of an Ed448 private key.
pub fn decaf_ed448_convert_private_key_to_x448(
    ed: &[u8; DECAF_EDDSA_448_PRIVATE_BYTES],
) -> [u8; X_PRIVATE_BYTES] {
    // pass the private key through hash_hash function
    // and keep the first DECAF_X448_PRIVATE_BYTES bytes
    hash_hash(ed)
}

/// Returns the public key of `privkey`.
pub fn decaf_ed448_derive_public_key(
    privkey: &[u8; DECAF_EDDSA_448_PRIVATE_BYTES],
) -> [u8; DECAF_EDDSA_448_PUBLIC_BYTES] {
    // only this much used for keygen
    let mut secret_scalar_ser: [u8; DECAF_EDDSA_448_PRIVATE_BYTES] = hash_hash(privkey);
    clamp(&mut secret_scalar_ser);

    let mut secret_scalar = Scalar::decode_long(&secret_scalar_ser);
    decaf_bzero(&mut secret_scalar_ser);

    // Since we are going to mul_by_cofactor during encoding, divide by it here.
    let mut c = 1;
    while c < EDDSA_ENCODE_RATIO {
        secret_scalar = secret_scalar.halve();
        c <<= 1;
    }

    let p = Point::precomputed_scalarmul(&Precomputed::BASE, &secret_scalar);

    p.point_mul_by_ratio_and_encode_like_eddsa()
}

fn decaf_ed448_sign_internal(
    privkey: &[u8; DECAF_EDDSA_448_PRIVATE_BYTES],
    pubkey: &[u8; DECAF_EDDSA_448_PUBLIC_BYTES],
    message: &[u8],
    mode: Mode,
    context: &[u8],
) -> Result<[u8; DECAF_EDDSA_448_SIGNATURE_BYTES], SigningError> {
    // Schedule the secret key
    let mut expanded: [u8; 2 * DECAF_EDDSA_448_PRIVATE_BYTES] = hash_hash(privkey);
    let (secret_scalar_ser, seed) = expanded.split_at(DECAF_EDDSA_448_PRIVATE_BYTES);
    let mut clamped = [0; DECAF_EDDSA_448_PRIVATE_BYTES];
    clamped.copy_from_slice(secret_scalar_ser);
    clamp(&mut clamped);
    let secret_scalar = Scalar::decode_long(&clamped);
    decaf_bzero(&mut clamped);

    // Hash to create the nonce
    let hash = hash_init_with_dom(mode, context).map(|mut hash| {
        hash.update(seed);
        hash.update(message);
        hash
    });
    decaf_bzero(&mut expanded);
    let hash = hash?;

    // Decode the nonce
    let mut nonce: [u8; 2 * DECAF_EDDSA_448_PRIVATE_BYTES] = hash_final(hash);
    let nonce_scalar = Scalar::decode_long(&nonce);
    decaf_bzero(&mut nonce);

    // Scalarmul to create the nonce-point
    let mut nonce_scalar_2 = nonce_scalar.halve();
    let mut c = 2;
    while c < EDDSA_ENCODE_RATIO {
        nonce_scalar_2 = nonce_scalar_2.halve();
        c <<= 1;
    }

    let p = Point::precomputed_scalarmul(&Precomputed::BASE, &nonce_scalar_2);
    let nonce_point = p.point_mul_by_ratio_and_encode_like_eddsa();

    // Compute the challenge
    let mut hash = hash_init_with_dom(mode, context)?;
    hash.update(&nonce_point);
    hash.update(pubkey);
    hash.update(message);
    let challenge: [u8; 2 * DECAF_EDDSA_448_PRIVATE_BYTES] = hash_final(hash);
    let challenge_scalar = Scalar::decode_long(&challenge);

    let challenge_scalar = challenge_scalar.mul(&secret_scalar);
    let challenge_scalar = challenge_scalar.add(&nonce_scalar);

    let mut signature = [0; DECAF_EDDSA_448_SIGNATURE_BYTES];
    let (r, s) = signature.split_at_mut(DECAF_EDDSA_448_PUBLIC_BYTES);
    r.copy_from_slice(&nonce_point);
    s[..SCALAR_SER_BYTES].copy_from_slice(&challenge_scalar.encode());
    Ok(signature)
}

/// Returns the signature of `message` under `privkey`, whose public key is `pubkey`.
///
/// # Errors
///
/// If `pubkey` is not the public key of `privkey`, or `context` is longer than 255 bytes.
pub fn decaf_ed448_sign(
    privkey: &[u8; DECAF_EDDSA_448_PRIVATE_BYTES],
    pubkey: &[u8; DECAF_EDDSA_448_PUBLIC_BYTES],
    message: &[u8],
    mode: Mode,
    context: &[u8],
) -> Result<[u8; DECAF_EDDSA_448_SIGNATURE_BYTES], SigningError> {
    let rederived_pubkey = decaf_ed448_derive_public_key(privkey);
    if !bool::from(rederived_pubkey.ct_eq(pubkey)) {
        return Err(SigningError::MismatchedPublicKey);
    }
    decaf_ed448_sign_internal(privkey, &rederived_pubkey, message, mode, context)
}

/// Returns the signature of the message fed to `hash` under `privkey`.
///
/// # Errors
///
/// If `pubkey` is not the public key of `privkey`, or `context` is longer than 255 bytes.
pub fn decaf_ed448_sign_prehash(
    privkey: &[u8; DECAF_EDDSA_448_PRIVATE_BYTES],
    pubkey: &[u8; DECAF_EDDSA_448_PUBLIC_BYTES],
    hash: &Shake256,
    context: &[u8],
) -> Result<[u8; DECAF_EDDSA_448_SIGNATURE_BYTES], SigningError> {
    let hash_output: [u8; EDDSA_PREHASH_BYTES] = hash_final(hash.clone());

    let rederived_pubkey = decaf_ed448_derive_public_key(privkey);
    if !bool::from(rederived_pubkey.ct_eq(pubkey)) {
        return Err(SigningError::MismatchedPublicKey);
    }

    decaf_ed448_sign_internal(privkey, &rederived_pubkey, &hash_output, Mode::Ed448ph, context)
}

impl Keypair {
    /// Returns the key pair of `privkey`.
    pub fn decaf_ed448_derive_keypair(
        privkey: &[u8; DECAF_EDDSA_448_PRIVATE_BYTES],
    ) -> Self {
        Self {
            privkey: *privkey,
            pubkey: decaf_ed448_derive_public_key(privkey),
        }
    }

    /// Returns the public key.
    pub fn decaf_ed448_keypair_extract_public_key(
        &self,
    ) -> [u8; DECAF_EDDSA_448_PUBLIC_BYTES] {
        self.pubkey
    }

    /// Returns the private key.
    pub fn decaf_ed448_keypair_extract_private_key(
        &self,
    ) -> [u8; DECAF_EDDSA_448_PRIVATE_BYTES] {
        self.privkey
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
    ) -> Result<[u8; DECAF_EDDSA_448_SIGNATURE_BYTES], SigningError> {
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
    ) -> Result<[u8; DECAF_EDDSA_448_SIGNATURE_BYTES], SigningError> {
        let hash_output: [u8; EDDSA_PREHASH_BYTES] = hash_final(hash.clone());
        decaf_ed448_sign_internal(&self.privkey, &self.pubkey, &hash_output, Mode::Ed448ph, context)
    }
}

/// Verifies `signature` on `message` under `pubkey`. The time depends on all inputs.
///
/// # Errors
///
/// If the signature does not verify.
pub fn decaf_ed448_verify(
    signature: &[u8; DECAF_EDDSA_448_SIGNATURE_BYTES],
    pubkey: &[u8; DECAF_EDDSA_448_PUBLIC_BYTES],
    message: &[u8],
    mode: Mode,
    context: &[u8],
) -> Result<(), SigningError> {
    let (r, s) = signature.split_at(DECAF_EDDSA_448_PUBLIC_BYTES);
    let mut r_bytes = [0; DECAF_EDDSA_448_PUBLIC_BYTES];
    r_bytes.copy_from_slice(r);

    let pk_point = Point::point_decode_like_eddsa_and_mul_by_ratio(pubkey);
    let Some(pk_point) = Option::<Point>::from(pk_point) else {
        return Err(SigningError::InvalidPublicKeyBytes);
    };

    let r_point = Point::point_decode_like_eddsa_and_mul_by_ratio(&r_bytes);
    let Some(r_point) = Option::<Point>::from(r_point) else {
        return Err(SigningError::InvalidSignatureRComponent);
    };

    // Compute the challenge
    let mut hash = hash_init_with_dom(mode, context)?;
    hash.update(&r_bytes);
    hash.update(pubkey);
    hash.update(message);
    let challenge: [u8; 2 * DECAF_EDDSA_448_PRIVATE_BYTES] = hash_final(hash);
    let challenge_scalar = Scalar::decode_long(&challenge);
    let challenge_scalar = Scalar::ZERO.sub(&challenge_scalar);

    let (response, rest) = s.split_at(SCALAR_SER_BYTES);
    let mut response_bytes = [0; SCALAR_SER_BYTES];
    response_bytes.copy_from_slice(response);
    let Some(mut response_scalar) = Option::<Scalar>::from(Scalar::decode(&response_bytes)) else {
        return Err(SigningError::InvalidSignatureSComponent);
    };

    if rest.iter().any(|byte| *byte != 0x00) {
        return Err(SigningError::InvalidSignatureSComponent);
    }

    let mut c = 1;
    while c < EDDSA_DECODE_RATIO {
        response_scalar = response_scalar.add(&response_scalar);
        c <<= 1;
    }

    // pk_point = -c(x(P)) + (cx + k)G = kG
    let pk_point =
        Point::base_double_scalarmul_non_secret(&response_scalar, &pk_point, &challenge_scalar);
    if bool::from(pk_point.point_eq(&r_point)) {
        Ok(())
    } else {
        Err(SigningError::Verify)
    }
}

/// Verifies `signature` on the message fed to `hash` under `pubkey`.
///
/// # Errors
///
/// If the signature does not verify.
pub fn decaf_ed448_verify_prehash(
    signature: &[u8; DECAF_EDDSA_448_SIGNATURE_BYTES],
    pubkey: &[u8; DECAF_EDDSA_448_PUBLIC_BYTES],
    hash: &Shake256,
    context: &[u8],
) -> Result<(), SigningError> {
    let hash_output: [u8; EDDSA_PREHASH_BYTES] = hash_final(hash.clone());
    decaf_ed448_verify(signature, pubkey, &hash_output, Mode::Ed448ph, context)
}

#[cfg(test)]
mod tests;
