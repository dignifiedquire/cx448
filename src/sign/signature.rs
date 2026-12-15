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
    /// Returns the signature of `msg` with an empty context, the "Ed448" mode.
    fn try_sign(&self, msg: &[u8]) -> Result<Signature, Error> {
        self.sign_ctx(&[], msg).map_err(|_| Error::new())
    }
}

impl Verifier<Signature> for SigningKey {
    fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), Error> {
        self.verifying_key().verify(msg, signature)
    }
}

impl Verifier<Signature> for VerifyingKey {
    /// Verifies `signature` on `msg` with an empty context, the "Ed448" mode.
    fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), Error> {
        self.verify_raw(signature, msg).map_err(|_| Error::new())
    }
}

impl PrehashSigner<Signature> for SigningKey {
    /// Returns the signature of a message whose 64 bytes of SHAKE256 output are `prehash`,
    /// with an empty context, the "Ed448ph" mode.
    fn sign_prehash(&self, prehash: &[u8]) -> Result<Signature, Error> {
        let prehash = <&[u8; EDDSA_PREHASH_BYTES]>::try_from(prehash).map_err(|_| Error::new())?;
        self.sign_prehashed_bytes(&[], prehash)
            .map_err(|_| Error::new())
    }
}

impl PrehashVerifier<Signature> for VerifyingKey {
    /// Verifies `signature` on a message whose 64 bytes of SHAKE256 output are `prehash`,
    /// with an empty context, the "Ed448ph" mode.
    fn verify_prehash(&self, prehash: &[u8], signature: &Signature) -> Result<(), Error> {
        let prehash = <&[u8; EDDSA_PREHASH_BYTES]>::try_from(prehash).map_err(|_| Error::new())?;
        self.verify_prehashed_bytes(signature, &[], prehash)
            .map_err(|_| Error::new())
    }
}
