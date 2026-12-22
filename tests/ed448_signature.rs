//! Ed448 through the traits of the `signature` crate.

#![cfg(feature = "signature")]

#[path = "../src/eddsa/tests/vectors.rs"]
mod vectors;

use cx448::{
    Signature, SigningKey,
    shake::{
        Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    },
    signature::{
        SignatureEncoding, Signer, Verifier,
        hazmat::{PrehashSigner, PrehashVerifier},
    },
};
use vectors::VECTORS;

fn prehash(message: &[u8]) -> [u8; 64] {
    let mut hasher = Shake256::default();
    hasher.update(message);
    let mut out = [0; 64];
    hasher.finalize_xof().read(&mut out);
    out
}

#[test]
fn signing_and_verifying_match_rfc_8032() {
    let mut checked = 0;
    for vector in VECTORS
        .iter()
        .filter(|v| !v.prehashed && v.context.is_empty())
    {
        let key = SigningKey::from(&vector.secret_key);
        let signature: Signature = key.sign(vector.message);
        assert_eq!(signature.to_bytes(), vector.signature, "{}", vector.name);

        let verifying_key = key.verifying_key();
        assert_eq!(verifying_key.to_bytes(), vector.public_key);
        assert!(verifying_key.verify(vector.message, &signature).is_ok());
        assert!(key.verify(vector.message, &signature).is_ok());
        let mut other = vector.message.to_vec();
        other.push(0);
        assert!(verifying_key.verify(&other, &signature).is_err());
        checked += 1;
    }
    assert!(checked >= 8);
}

#[test]
fn prehash_signing_and_verifying_match_rfc_8032() {
    let mut checked = 0;
    for vector in VECTORS
        .iter()
        .filter(|v| v.prehashed && v.context.is_empty())
    {
        let key = SigningKey::from(&vector.secret_key);
        let digest = prehash(vector.message);
        let signature: Signature = key.sign_prehash(&digest).unwrap();
        assert_eq!(signature.to_bytes(), vector.signature, "{}", vector.name);

        let verifying_key = key.verifying_key();
        assert!(verifying_key.verify_prehash(&digest, &signature).is_ok());
        assert!(verifying_key.verify(vector.message, &signature).is_err());
        checked += 1;
    }
    assert!(checked >= 1);
}

#[test]
fn a_signing_key_verifies_only_its_own_signature_on_the_signed_message() {
    let key = SigningKey::from(&VECTORS[0].secret_key);
    let other = SigningKey::from(&VECTORS[1].secret_key);
    let signature: Signature = key.sign(b"message");
    assert!(key.verify(b"message", &signature).is_ok());
    assert!(key.verify(b"another message", &signature).is_err());
    assert!(other.verify(b"message", &signature).is_err());

    let of_other: Signature = other.sign(b"message");
    assert!(key.verify(b"message", &of_other).is_err());
    let mut changed = signature.to_bytes();
    changed[0] ^= 1;
    assert!(
        key.verify(b"message", &Signature::from_bytes(&changed))
            .is_err()
    );
}

#[test]
fn a_prehash_of_another_length_is_an_error() {
    let key = SigningKey::from(&VECTORS[0].secret_key);
    let signature: Signature = key.sign_prehash(&[0; 64]).unwrap();
    for length in [0, 63, 65] {
        let digest = vec![0; length];
        assert!(PrehashSigner::<Signature>::sign_prehash(&key, &digest).is_err());
        assert!(
            key.verifying_key()
                .verify_prehash(&digest, &signature)
                .is_err()
        );
    }
}

#[test]
fn a_signature_encodes_as_its_114_bytes() {
    let signature = Signature::from_bytes(&VECTORS[0].signature);
    assert_eq!(signature.encoded_len(), 114);
    assert_eq!(
        SignatureEncoding::to_bytes(&signature),
        VECTORS[0].signature
    );
    let bytes: [u8; 114] = signature.into();
    assert_eq!(Signature::try_from(&bytes[..]).unwrap(), signature);
}
