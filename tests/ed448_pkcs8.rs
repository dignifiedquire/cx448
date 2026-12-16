//! The PKCS#8 and SPKI encodings of Ed448 keys, against the key files of OpenSSL's test data.

#![cfg(feature = "pkcs8")]

use cx448::{
    ED448_ALGORITHM_OID, SigningKey, VerifyingKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
use hex_literal::hex;

// Test 1 of RFC 8032, section 7.4, the key of the files.
const SECRET_KEY: [u8; 57] = hex!(
    "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3"
    "528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b"
);
const PUBLIC_KEY: [u8; 57] = hex!(
    "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778"
    "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"
);

// `ED448-1` and `ED448-1-PUBLIC` of OpenSSL's `evppkey_ecx.txt`.
const PKCS8_V1: &[u8] = include_bytes!("data/ed448-pkcs8-v1.der");
const SPKI: &[u8] = include_bytes!("data/ed448-spki.der");
// No published file has the public key inside. `research/gen-pkcs8-vectors.py` builds this one
// from the two above and keeps it only if OpenSSL accepts it.
const PKCS8_V2: &[u8] = include_bytes!("data/ed448-pkcs8-v2-constructed.der");

fn replaced(der: &[u8], index: usize, byte: u8) -> Vec<u8> {
    let mut der = der.to_vec();
    der[index] = byte;
    der
}

#[test]
fn private_keys_decode_with_and_without_the_public_key() {
    for der in [PKCS8_V1, PKCS8_V2] {
        let key = SigningKey::from_pkcs8_der(der).unwrap();
        assert_eq!(key.to_bytes(), SECRET_KEY);
        assert_eq!(key.verifying_key().to_bytes(), PUBLIC_KEY);
    }
}

#[test]
fn a_public_key_decodes() {
    let key = VerifyingKey::from_public_key_der(SPKI).unwrap();
    assert_eq!(key.to_bytes(), PUBLIC_KEY);
}

#[test]
fn the_identifier_is_the_one_of_rfc_8410() {
    assert_eq!(ED448_ALGORITHM_OID.as_bytes(), [0x2b, 0x65, 0x71]);
}

#[test]
fn malformed_private_keys_do_not_decode() {
    let last = PKCS8_V2.len() - 1;
    let other_public_key = replaced(PKCS8_V2, last - 20, PKCS8_V2[last - 20] ^ 1);
    assert!(SigningKey::from_pkcs8_der(&other_public_key).is_err());

    // 1.3.101.112 is Ed25519.
    let other_algorithm = replaced(PKCS8_V1, 11, 0x70);
    assert_eq!(PKCS8_V1[11], 0x71);
    assert!(SigningKey::from_pkcs8_der(&other_algorithm).is_err());

    // The inner octet string claims 56 bytes.
    let short_inner_length = replaced(PKCS8_V1, 15, 0x38);
    assert_eq!(PKCS8_V1[14..16], [0x04, 0x39]);
    assert!(SigningKey::from_pkcs8_der(&short_inner_length).is_err());

    // The algorithm identifier carries a NULL as its parameters.
    let mut with_parameters = vec![0x30, 0x49, 0x02, 0x01, 0x00, 0x30, 0x07];
    with_parameters.extend_from_slice(&PKCS8_V1[7..12]);
    with_parameters.extend_from_slice(&[0x05, 0x00]);
    with_parameters.extend_from_slice(&PKCS8_V1[12..]);
    assert!(SigningKey::from_pkcs8_der(&with_parameters).is_err());

    assert!(SigningKey::from_pkcs8_der(&PKCS8_V1[..PKCS8_V1.len() - 1]).is_err());
    assert!(SigningKey::from_pkcs8_der(SPKI).is_err());
}

#[test]
fn malformed_public_keys_do_not_decode() {
    let other_algorithm = replaced(SPKI, 8, 0x70);
    assert_eq!(SPKI[8], 0x71);
    assert!(VerifyingKey::from_public_key_der(&other_algorithm).is_err());

    // The top byte may only hold the sign bit.
    let last = SPKI.len() - 1;
    let not_a_point = replaced(SPKI, last, 0x7f);
    assert!(VerifyingKey::from_public_key_der(&not_a_point).is_err());

    let mut with_parameters = vec![0x30, 0x45, 0x30, 0x07];
    with_parameters.extend_from_slice(&SPKI[4..9]);
    with_parameters.extend_from_slice(&[0x05, 0x00]);
    with_parameters.extend_from_slice(&SPKI[9..]);
    assert!(VerifyingKey::from_public_key_der(&with_parameters).is_err());

    assert!(VerifyingKey::from_public_key_der(&SPKI[..last]).is_err());
    assert!(VerifyingKey::from_public_key_der(PKCS8_V1).is_err());
}

#[cfg(feature = "alloc")]
mod encoding {
    use cx448::{
        SigningKey,
        pkcs8::{EncodePrivateKey, EncodePublicKey},
    };

    use super::{PKCS8_V1, SECRET_KEY, SPKI};

    #[test]
    fn a_private_key_encodes_as_openssl_writes_it() {
        let key = SigningKey::from(&SECRET_KEY);
        assert_eq!(key.to_pkcs8_der().unwrap().as_bytes(), PKCS8_V1);
    }

    #[test]
    fn a_public_key_encodes() {
        let key = SigningKey::from(&SECRET_KEY).verifying_key();
        assert_eq!(key.to_public_key_der().unwrap().as_bytes(), SPKI);
    }
}
