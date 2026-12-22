//! Ed448 through the public interface.

#![allow(
    clippy::expect_used,
    reason = "the loader of the test vectors runs only inside tests"
)]

#[path = "../src/eddsa/tests/vectors.rs"]
mod vectors;

use std::fs::File;

use cx448::{
    Signature, SignatureError, SigningKey, VerifyingKey,
    ed448::SecretKey,
    edwards::{CompressedEdwardsY, EdwardsPoint, EdwardsScalarBytes},
    shake::{
        Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    },
};
use serde::Deserialize;
use vectors::VECTORS;

#[derive(Deserialize)]
struct TestFile {
    #[serde(rename(deserialize = "testGroups"))]
    groups: Vec<TestGroup>,
}

#[derive(Deserialize)]
struct TestGroup {
    #[serde(rename(deserialize = "publicKey"))]
    public_key: PublicKey,
    tests: Vec<Test>,
}

#[derive(Deserialize)]
struct PublicKey {
    #[serde(with = "hex::serde")]
    pk: Vec<u8>,
}

#[derive(Deserialize)]
struct Test {
    #[serde(rename(deserialize = "tcId"))]
    id: usize,
    #[serde(with = "hex::serde")]
    msg: Vec<u8>,
    #[serde(with = "hex::serde")]
    sig: Vec<u8>,
    result: String,
}

fn prehash(message: &[u8]) -> Shake256 {
    let mut hash = Shake256::default();
    hash.update(message);
    hash
}

#[test]
fn keys_and_signatures_match_rfc_8032() {
    for v in &VECTORS {
        let signing_key = SigningKey::from(EdwardsScalarBytes::from(v.secret_key));
        let verifying_key = signing_key.verifying_key();
        assert_eq!(verifying_key.to_bytes(), v.public_key, "{}", v.name);
        assert_eq!(signing_key.as_bytes(), &v.secret_key);
        assert_eq!(VerifyingKey::from_bytes(&v.public_key), Ok(verifying_key));

        let expected = Signature::from_bytes(&v.signature);
        if v.prehashed {
            let hash = prehash(v.message);
            let mut digest = [0; 64];
            hash.clone().finalize_xof().read(&mut digest);
            assert_eq!(signing_key.sign_prehashed(v.context, &hash), Ok(expected));
            assert_eq!(
                signing_key.sign_prehashed_bytes(v.context, &digest),
                Ok(expected)
            );
            assert_eq!(
                verifying_key.verify_prehashed(v.context, &hash, &expected),
                Ok(())
            );
            assert_eq!(
                verifying_key.verify_prehashed_bytes(v.context, &digest, &expected),
                Ok(())
            );
            assert_eq!(
                verifying_key.verify_ctx(v.context, v.message, &expected),
                Err(SignatureError::Verify)
            );
        } else {
            assert_eq!(
                signing_key.sign_ctx(v.context, v.message),
                Ok(expected),
                "{}",
                v.name
            );
            assert_eq!(
                verifying_key.verify_ctx(v.context, v.message, &expected),
                Ok(())
            );
            if v.context.is_empty() {
                assert_eq!(signing_key.sign_raw(v.message), expected);
                assert_eq!(verifying_key.verify_raw(v.message, &expected), Ok(()));
            } else {
                assert_eq!(
                    verifying_key.verify_raw(v.message, &expected),
                    Err(SignatureError::Verify)
                );
            }
        }
    }
}

#[test]
fn verification_agrees_with_wycheproof() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/thirdparty/wycheproof/testvectors_v1/ed448_test.json"
    );
    let data_file = File::open(path)
        .expect("failed to open data file (try running `git submodule update --init`)");
    let file: TestFile = serde_json::from_reader(data_file).expect("invalid test JSON");
    let mut count = 0;
    for group in &file.groups {
        let verifying_key = VerifyingKey::try_from(group.public_key.pk.as_slice()).unwrap();
        for test in &group.tests {
            count += 1;
            let is_valid = Signature::try_from(test.sig.as_slice())
                .and_then(|signature| verifying_key.verify_raw(&test.msg, &signature))
                .is_ok();
            assert_eq!(is_valid, test.result == "valid", "tcId {}", test.id);
        }
    }
    assert!(count > 80);
}

#[test]
fn a_context_of_256_bytes_is_an_error() {
    let signing_key = SigningKey::from(&VECTORS[0].secret_key);
    assert!(signing_key.sign_ctx(&[0; 255], b"message").is_ok());
    assert_eq!(
        signing_key.sign_ctx(&[0; 256], b"message"),
        Err(SignatureError::PrehashedContextLength)
    );
    assert_eq!(
        signing_key.sign_prehashed(&[0; 256], &prehash(b"message")),
        Err(SignatureError::PrehashedContextLength)
    );
}

#[test]
fn byte_conversions_check_lengths_and_points() {
    let v = &VECTORS[0];
    assert_eq!(
        SigningKey::try_from(&v.secret_key[..]),
        Ok(SigningKey::from(v.secret_key))
    );
    assert!(SigningKey::try_from(&v.secret_key[..56]).is_err());
    let secret: SecretKey = v.secret_key;
    assert_eq!(SigningKey::from(secret).to_bytes(), v.secret_key);

    assert_eq!(
        Signature::try_from(&v.signature[..113]),
        Err(SignatureError::InvalidSignatureLength)
    );
    assert_eq!(
        Signature::try_from([v.signature.as_slice(), &[0]].concat().as_slice()),
        Err(SignatureError::InvalidSignatureLength)
    );
    let signature = Signature::from(v.signature);
    assert_eq!(signature.to_bytes(), v.signature);
    assert_eq!(signature.r_bytes(), &v.signature[..57]);
    assert_eq!(signature.s_bytes(), &v.signature[57..]);

    assert!(VerifyingKey::try_from(&v.public_key[..56]).is_err());
    let mut off_curve = v.public_key;
    off_curve[56] |= 0x01;
    assert_eq!(
        VerifyingKey::from_bytes(&off_curve),
        Err(SignatureError::InvalidPublicKeyBytes)
    );
    let verifying_key = VerifyingKey::from_bytes(&v.public_key).unwrap();
    assert_eq!(verifying_key.as_bytes(), &v.public_key);
    assert_eq!(verifying_key.as_ref(), v.public_key);
}

#[test]
fn the_points_of_low_order_are_not_verifying_keys() {
    let mut identity = [0; 57];
    identity[0] = 0x01;
    let mut order_two = [0xff; 57];
    (order_two[0], order_two[28], order_two[56]) = (0xfe, 0xfe, 0x00);
    let order_four = [0; 57];
    let mut other_order_four = [0; 57];
    other_order_four[56] = 0x80;
    for bytes in [identity, order_two, order_four, other_order_four] {
        assert_eq!(
            VerifyingKey::from_bytes(&bytes),
            Err(SignatureError::InvalidPublicKeyBytes)
        );
        assert_eq!(
            VerifyingKey::try_from(&bytes[..]),
            Err(SignatureError::InvalidPublicKeyBytes)
        );
    }
}

#[test]
fn a_key_with_a_part_of_low_order_is_a_verifying_key_as_in_libdecaf() {
    let mut order_two = [0xff; 57];
    (order_two[0], order_two[28], order_two[56]) = (0xfe, 0xfe, 0x00);
    let order_four = [0; 57];
    let mut other_order_four = [0; 57];
    other_order_four[56] = 0x80;
    let decode = |bytes: [u8; 57]| -> EdwardsPoint {
        CompressedEdwardsY(bytes)
            .decompress_unchecked()
            .unwrap()
            .to_edwards()
    };
    let honest = SigningKey::from(&[7; 57]).verifying_key();
    for bytes in [order_two, order_four, other_order_four] {
        let mixed = decode(honest.to_bytes()) + decode(bytes);
        assert!(!bool::from(mixed.is_torsion_free()));
        let key = VerifyingKey::from_bytes(&mixed.compress().0).unwrap();
        assert_ne!(key, honest);
    }
}

#[test]
fn verifying_keys_are_equal_exactly_when_their_bytes_are() {
    let first = SigningKey::from(&[1; 57]).verifying_key();
    let second = SigningKey::from(&[2; 57]).verifying_key();
    assert_ne!(first.to_bytes(), second.to_bytes());
    assert_ne!(first, second);
    assert_eq!(first, VerifyingKey::from_bytes(first.as_bytes()).unwrap());
}

#[test]
fn an_honest_key_does_not_accept_the_zero_signature() {
    let key = SigningKey::from(&[7; 57]).verifying_key();
    let zero = Signature::from_bytes(&[0; 114]);
    assert!(key.verify_raw(b"a message", &zero).is_err());
}

#[test]
fn a_signing_key_of_another_length_is_an_error() {
    assert_eq!(
        SigningKey::try_from(&[0; 56][..]),
        Err(SignatureError::InvalidSecretKeyLength)
    );
}

#[test]
fn a_signing_key_does_not_print_its_bytes() {
    let signing_key = SigningKey::from([0x42; 57]);
    let printed = format!("{signing_key:?}");
    assert!(!printed.contains("66, 66"));
    assert!(printed.contains("VerifyingKey"));
}

#[cfg(feature = "zeroize")]
#[test]
fn zeroize_clears_the_secret_of_a_signing_key_and_keeps_its_verifying_key() {
    use zeroize::Zeroize;

    let mut signing_key = SigningKey::from([7; 57]);
    let verifying_key = signing_key.verifying_key();
    signing_key.zeroize();
    assert_eq!(signing_key.to_bytes(), [0; 57]);
    assert_eq!(signing_key.verifying_key(), verifying_key);
}

#[cfg(feature = "rand_core")]
#[test]
fn a_generated_key_is_the_next_57_bytes_of_the_generator() {
    use chacha20::{
        ChaCha8Rng,
        rand_core::{Rng, SeedableRng},
    };
    use cx448::Generate;

    let mut rng = ChaCha8Rng::from_seed([9; 32]);
    let mut copy = ChaCha8Rng::from_seed([9; 32]);
    let mut drawn = [[0; 57]; 2];
    for bytes in &mut drawn {
        copy.fill_bytes(bytes);
        assert_eq!(SigningKey::generate_from_rng(&mut rng).to_bytes(), *bytes);
    }
    assert_ne!(drawn[0], drawn[1]);
}

#[cfg(feature = "rand_core")]
#[test]
fn a_generated_key_signs_and_verifies() {
    use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
    use cx448::Generate;

    let mut rng = ChaCha8Rng::from_seed([9; 32]);
    let signing_key = SigningKey::generate_from_rng(&mut rng);
    let other = SigningKey::generate_from_rng(&mut rng);
    assert_ne!(signing_key, other);
    let signature = signing_key.sign_raw(b"message");
    assert_eq!(
        signing_key
            .verifying_key()
            .verify_raw(b"message", &signature),
        Ok(())
    );
    assert_eq!(
        other.verifying_key().verify_raw(b"message", &signature),
        Err(SignatureError::Verify)
    );
}
