//! The traits of the `signature` crate for Ed448.

use signature::{
    Error, SignatureEncoding, Signer, Verifier,
    hazmat::{PrehashSigner, PrehashVerifier},
};

use super::{Signature, SignatureBytes, SigningKey, VerifyingKey};
use crate::eddsa::EDDSA_PREHASH_BYTES;

impl From<Signature> for SignatureBytes {
    fn from(signature: Signature) -> Self {
        signature.to_bytes()
    }
}

impl SignatureEncoding for Signature {
    type Repr = SignatureBytes;
}

impl Signer<Signature> for SigningKey {
    /// Sign a `msg` with this [`SigningKey`] using the Ed448 algorithm, with an empty context.
    fn try_sign(&self, msg: &[u8]) -> Result<Signature, Error> {
        self.sign_ctx(&[], msg).map_err(|_| Error::new())
    }
}

impl Verifier<Signature> for SigningKey {
    /// Verify a `signature` on a `msg` with this signing key's public key.
    fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), Error> {
        self.verifying_key().verify(msg, signature)
    }
}

impl Verifier<Signature> for VerifyingKey {
    /// Verify a `signature` on a `msg` with this public key, using the Ed448 algorithm with an
    /// empty context.
    fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), Error> {
        self.verify_raw(msg, signature).map_err(|_| Error::new())
    }
}

impl PrehashSigner<Signature> for SigningKey {
    /// Sign a `prehash`, the 64 bytes of SHAKE256 output of a message, with this
    /// [`SigningKey`] using the Ed448ph algorithm, with an empty context.
    fn sign_prehash(&self, prehash: &[u8]) -> Result<Signature, Error> {
        let prehash = <&[u8; EDDSA_PREHASH_BYTES]>::try_from(prehash).map_err(|_| Error::new())?;
        self.sign_prehashed_bytes(&[], prehash)
            .map_err(|_| Error::new())
    }
}

impl PrehashVerifier<Signature> for VerifyingKey {
    /// Verify a `signature` on a `prehash`, the 64 bytes of SHAKE256 output of a message,
    /// using the Ed448ph algorithm with an empty context.
    fn verify_prehash(&self, prehash: &[u8], signature: &Signature) -> Result<(), Error> {
        let prehash = <&[u8; EDDSA_PREHASH_BYTES]>::try_from(prehash).map_err(|_| Error::new())?;
        self.verify_prehashed_bytes(&[], prehash, signature)
            .map_err(|_| Error::new())
    }
}
