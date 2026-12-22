extern crate alloc;

mod vectors;
mod wycheproof;

use alloc::format;

use hex_literal::hex;
use proptest::prelude::*;
use shake::digest::Update;
use vectors::{VECTORS, Vector};

use super::{
    Keypair, Mode, PrivateKey, Signature, SignatureError, decaf_ed448_convert_private_key_to_x448,
    decaf_ed448_derive_public_key, decaf_ed448_prehash_init, decaf_ed448_sign,
    decaf_ed448_sign_prehash, decaf_ed448_verify, decaf_ed448_verify_prehash,
    derive_public_key_and_point,
};
use crate::{
    edwards::CompressedEdwardsY,
    point::{
        EddsaPoint, Point, Precomputed, decaf_ed448_convert_public_key_to_x448,
        decaf_x448_derive_public_key,
    },
};

const IDENTITY: [u8; 57] = hex!(
    "01000000000000000000000000000000000000000000000000000000
     0000000000000000000000000000000000000000000000000000000000"
);
const ORDER_2: [u8; 57] = hex!(
    "feffffffffffffffffffffffffffffffffffffffffffffffffffffff
     feffffffffffffffffffffffffffffffffffffffffffffffffffffff00"
);
const ORDER_4: [u8; 57] = hex!(
    "00000000000000000000000000000000000000000000000000000000
     0000000000000000000000000000000000000000000000000000000000"
);
const ORDER_4_NEGATED: [u8; 57] = hex!(
    "00000000000000000000000000000000000000000000000000000000
     0000000000000000000000000000000000000000000000000000000080"
);

fn raw_public_key(secret_key: &[u8; 57]) -> [u8; 57] {
    decaf_ed448_derive_public_key(&PrivateKey(*secret_key)).0
}

fn raw_sign(
    secret_key: &[u8; 57],
    public_key: &[u8; 57],
    message: &[u8],
    mode: Mode,
    context: &[u8],
) -> Result<[u8; 114], SignatureError> {
    let (secret_key, public_key) = (PrivateKey(*secret_key), EddsaPoint(*public_key));
    decaf_ed448_sign(&secret_key, &public_key, message, mode, context).map(Signature::to_bytes)
}

fn raw_sign_prehash(
    secret_key: &[u8; 57],
    public_key: &[u8; 57],
    hash: &shake::Shake256,
    context: &[u8],
) -> Result<[u8; 114], SignatureError> {
    let (secret_key, public_key) = (PrivateKey(*secret_key), EddsaPoint(*public_key));
    decaf_ed448_sign_prehash(&secret_key, &public_key, hash, context).map(Signature::to_bytes)
}

fn raw_verify(
    signature: &[u8; 114],
    public_key: &[u8; 57],
    message: &[u8],
    mode: Mode,
    context: &[u8],
) -> Result<(), SignatureError> {
    let signature = Signature::from_bytes(signature);
    decaf_ed448_verify(&signature, &EddsaPoint(*public_key), message, mode, context)
}

pub(super) fn verify_with_full_size_scalars(
    signature: &[u8; 114],
    public_key: &[u8; 57],
    message: &[u8],
    mode: Mode,
    context: &[u8],
) -> Result<(), SignatureError> {
    let signature = Signature::from_bytes(signature);
    let pk_point = Point::point_decode_like_eddsa_and_mul_by_ratio(&EddsaPoint(*public_key));
    let Some(pk_point) = Option::<Point>::from(pk_point) else {
        return Err(SignatureError::InvalidPublicKeyBytes);
    };
    let r_point = Point::point_decode_like_eddsa_and_mul_by_ratio(&signature.r);
    let Some(r_point) = Option::<Point>::from(r_point) else {
        return Err(SignatureError::InvalidSignatureRComponent);
    };

    let mut hash = super::hash_init_with_dom(mode, context)?;
    hash.update(&signature.r.0);
    hash.update(public_key);
    hash.update(message);
    let challenge: [u8; 114] = super::hash_final(&mut hash);
    let challenge_scalar = super::Scalar::ZERO.sub(&super::Scalar::decode_long(&challenge));

    let (response, rest) = signature.s.split_at(super::SCALAR_SER_BYTES);
    let mut response_bytes = [0; super::SCALAR_SER_BYTES];
    response_bytes.copy_from_slice(response);
    let Some(response_scalar) =
        Option::<super::Scalar>::from(super::Scalar::decode(&response_bytes))
    else {
        return Err(SignatureError::InvalidSignatureSComponent);
    };
    if rest.iter().any(|byte| *byte != 0x00) {
        return Err(SignatureError::InvalidSignatureSComponent);
    }

    let sum =
        Point::base_double_scalarmul_non_secret(&response_scalar, &pk_point, &challenge_scalar);
    if bool::from(sum.point_eq(&r_point)) {
        Ok(())
    } else {
        Err(SignatureError::Verify)
    }
}

fn verify_both_ways(
    signature: &[u8; 114],
    public_key: &[u8; 57],
    message: &[u8],
    mode: Mode,
    context: &[u8],
) -> Result<(), SignatureError> {
    let result = raw_verify(signature, public_key, message, mode, context);
    assert_eq!(
        result,
        verify_with_full_size_scalars(signature, public_key, message, mode, context)
    );
    result
}

fn add_low_order(point: &[u8; 57], low_order: &[u8; 57]) -> [u8; 57] {
    let decode = |bytes: &[u8; 57]| {
        CompressedEdwardsY(*bytes)
            .decompress_unchecked()
            .unwrap()
            .to_edwards()
    };
    (decode(point) + decode(low_order)).compress().0
}

fn secret_scalar(secret_key: &[u8; 57]) -> super::Scalar {
    let mut secret_scalar_ser: [u8; 57] = super::hash_hash(secret_key);
    super::clamp(&mut secret_scalar_ser);
    super::Scalar::decode_long(&secret_scalar_ser)
}

fn nonce_point(nonce: &super::Scalar) -> [u8; 57] {
    Point::precomputed_scalarmul(&Precomputed::BASE, &nonce.halve().halve())
        .point_mul_by_ratio_and_encode_like_eddsa()
        .0
}

fn sign_with_nonce_point(
    secret: &super::Scalar,
    nonce: &super::Scalar,
    nonce_point: &[u8; 57],
    public_key: &[u8; 57],
    message: &[u8],
) -> [u8; 114] {
    let mut hash = super::hash_init_with_dom(Mode::Ed448, b"").unwrap();
    hash.update(nonce_point);
    hash.update(public_key);
    hash.update(message);
    let challenge: [u8; 114] = super::hash_final(&mut hash);
    let response = super::Scalar::decode_long(&challenge)
        .mul(secret)
        .add(nonce);

    let mut signature = [0; 114];
    signature[..57].copy_from_slice(nonce_point);
    signature[57..113].copy_from_slice(&response.encode());
    signature
}

fn raw_verify_prehash(
    signature: &[u8; 114],
    public_key: &[u8; 57],
    hash: &shake::Shake256,
    context: &[u8],
) -> Result<(), SignatureError> {
    let signature = Signature::from_bytes(signature);
    decaf_ed448_verify_prehash(&signature, &EddsaPoint(*public_key), hash, context)
}

fn sign(v: &Vector) -> Result<[u8; 114], SignatureError> {
    if v.prehashed {
        let mut hash = decaf_ed448_prehash_init();
        hash.update(v.message);
        raw_sign_prehash(&v.secret_key, &v.public_key, &hash, v.context)
    } else {
        raw_sign(
            &v.secret_key,
            &v.public_key,
            v.message,
            Mode::Ed448,
            v.context,
        )
    }
}

fn verify(
    v: &Vector,
    signature: &[u8; 114],
    public_key: &[u8; 57],
    message: &[u8],
    context: &[u8],
) -> Result<(), SignatureError> {
    if v.prehashed {
        let mut hash = decaf_ed448_prehash_init();
        hash.update(message);
        raw_verify_prehash(signature, public_key, &hash, context)
    } else {
        raw_verify(signature, public_key, message, Mode::Ed448, context)
    }
}

#[test]
fn derive_public_key_matches_rfc_8032() {
    for v in &VECTORS {
        assert_eq!(raw_public_key(&v.secret_key), v.public_key, "{}", v.name);
    }
}

#[test]
fn sign_matches_rfc_8032() {
    for v in &VECTORS {
        assert_eq!(sign(v), Ok(v.signature), "{}", v.name);
    }
}

#[test]
fn keypair_sign_matches_rfc_8032() {
    for v in &VECTORS {
        let keypair = Keypair::decaf_ed448_derive_keypair(&PrivateKey(v.secret_key));
        assert_eq!(
            keypair.decaf_ed448_keypair_extract_public_key().0,
            v.public_key
        );
        assert_eq!(
            keypair.decaf_ed448_keypair_extract_private_key().0,
            v.secret_key
        );
        let signature = if v.prehashed {
            let mut hash = decaf_ed448_prehash_init();
            hash.update(v.message);
            keypair
                .decaf_ed448_keypair_sign_prehash(&hash, v.context)
                .map(Signature::to_bytes)
        } else {
            keypair
                .decaf_ed448_keypair_sign(v.message, Mode::Ed448, v.context)
                .map(Signature::to_bytes)
        };
        assert_eq!(signature, Ok(v.signature), "{}", v.name);
    }
}

#[test]
fn verify_accepts_the_signatures_of_rfc_8032() {
    for v in &VECTORS {
        assert_eq!(
            verify(v, &v.signature, &v.public_key, v.message, v.context),
            Ok(()),
            "{}",
            v.name
        );
    }
}

#[test]
fn verify_rejects_every_single_bit_change_of_a_signature() {
    let v = &VECTORS[1];
    for bit in 0..114 * 8 {
        let mut signature = v.signature;
        signature[bit / 8] ^= 1 << (bit % 8);
        assert!(
            verify(v, &signature, &v.public_key, v.message, v.context).is_err(),
            "bit {bit}"
        );
    }
}

#[test]
fn verify_rejects_every_single_bit_change_of_a_public_key() {
    let v = &VECTORS[1];
    for bit in 0..57 * 8 {
        let mut public_key = v.public_key;
        public_key[bit / 8] ^= 1 << (bit % 8);
        assert!(
            verify(v, &v.signature, &public_key, v.message, v.context).is_err(),
            "bit {bit}"
        );
    }
}

#[test]
fn verify_rejects_a_changed_message_context_key_or_mode() {
    for v in &VECTORS {
        let mut message = [0; 1024];
        message[..v.message.len()].copy_from_slice(v.message);
        message[0] ^= 1;
        let changed = &message[..v.message.len().max(1)];
        assert_eq!(
            verify(v, &v.signature, &v.public_key, changed, v.context),
            Err(SignatureError::Verify)
        );
        assert_eq!(
            verify(v, &v.signature, &v.public_key, v.message, b"other"),
            Err(SignatureError::Verify)
        );
        let other_key = VECTORS[0].public_key;
        if other_key != v.public_key {
            assert_eq!(
                verify(v, &v.signature, &other_key, v.message, v.context),
                Err(SignatureError::Verify)
            );
        }
    }
    let (plain, prehashed) = (&VECTORS[1], &VECTORS[9]);
    assert_eq!(
        raw_verify(
            &plain.signature,
            &plain.public_key,
            plain.message,
            Mode::Ed448ph,
            plain.context
        ),
        Err(SignatureError::Verify)
    );
    assert_eq!(
        verify(
            plain,
            &prehashed.signature,
            &prehashed.public_key,
            prehashed.message,
            prehashed.context
        ),
        Err(SignatureError::Verify)
    );
}

#[test]
fn verify_rejects_a_response_that_is_not_reduced() {
    let v = &VECTORS[0];
    let order = super::Scalar::ZERO.sub(&super::Scalar::ONE).encode();
    let mut signature = v.signature;
    let mut carry = 1u16;
    for (byte, limb) in signature[57..113].iter_mut().zip(order) {
        let sum = u16::from(*byte) + u16::from(limb) + carry;
        *byte = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(
        verify(v, &signature, &v.public_key, v.message, v.context),
        Err(SignatureError::InvalidSignatureSComponent)
    );
}

#[test]
fn verify_rejects_a_negated_response() {
    let v = &VECTORS[0];
    let mut response_bytes = [0; 56];
    response_bytes.copy_from_slice(&v.signature[57..113]);
    let response = super::Scalar::decode(&response_bytes).unwrap();
    let mut signature = v.signature;
    signature[57..113].copy_from_slice(&super::Scalar::ZERO.sub(&response).encode());
    assert_eq!(
        verify(v, &signature, &v.public_key, v.message, v.context),
        Err(SignatureError::Verify)
    );
}

#[test]
fn verify_rejects_a_nonce_point_of_the_identity() {
    let v = &VECTORS[0];
    let mut signature = [0; 114];
    signature[0] = 1;

    let mut secret_scalar_ser: [u8; 57] = super::hash_hash(&v.secret_key);
    super::clamp(&mut secret_scalar_ser);
    let secret_scalar = super::Scalar::decode_long(&secret_scalar_ser);

    let mut hash = super::hash_init_with_dom(Mode::Ed448, v.context).unwrap();
    hash.update(&signature[..57]);
    hash.update(&v.public_key);
    hash.update(v.message);
    let challenge: [u8; 114] = super::hash_final(&mut hash);
    let response = super::Scalar::decode_long(&challenge).mul(&secret_scalar);
    signature[57..113].copy_from_slice(&response.encode());

    assert_eq!(
        verify(v, &signature, &v.public_key, v.message, v.context),
        Err(SignatureError::InvalidSignatureRComponent)
    );
}

#[test]
fn verify_agrees_with_the_full_size_scalars_on_rfc_8032() {
    for v in &VECTORS {
        let prehash: [u8; 64] = super::hash_hash(v.message);
        let (message, mode) = if v.prehashed {
            (&prehash[..], Mode::Ed448ph)
        } else {
            (v.message, Mode::Ed448)
        };
        assert_eq!(
            verify_both_ways(&v.signature, &v.public_key, message, mode, v.context),
            Ok(()),
            "{}",
            v.name
        );
        assert_eq!(
            verify_both_ways(&v.signature, &v.public_key, message, mode, b"other"),
            Err(SignatureError::Verify),
            "{}",
            v.name
        );
    }
}

#[test]
fn verify_agrees_with_the_full_size_scalars_on_every_single_bit_change() {
    let v = &VECTORS[2];
    for bit in 0..114 * 8 {
        let mut signature = v.signature;
        signature[bit / 8] ^= 1 << (bit % 8);
        assert!(
            verify_both_ways(&signature, &v.public_key, v.message, Mode::Ed448, v.context).is_err(),
            "bit {bit}"
        );
    }
}

#[test]
fn verify_ignores_a_low_order_part_of_the_public_key_as_the_full_size_scalars_do() {
    let v = &VECTORS[1];
    let secret_key = PrivateKey(v.secret_key);
    for low_order in [IDENTITY, ORDER_2, ORDER_4, ORDER_4_NEGATED] {
        let public_key = add_low_order(&v.public_key, &low_order);
        let signature = super::decaf_ed448_sign_internal(
            &secret_key,
            &EddsaPoint(public_key),
            v.message,
            Mode::Ed448,
            b"",
        )
        .unwrap()
        .to_bytes();
        assert_eq!(
            verify_both_ways(&signature, &public_key, v.message, Mode::Ed448, b""),
            Ok(())
        );
        assert_eq!(
            verify_both_ways(&signature, &public_key, b"other", Mode::Ed448, b""),
            Err(SignatureError::Verify)
        );
    }
}

#[test]
fn verify_ignores_a_low_order_part_of_the_nonce_point_as_the_full_size_scalars_do() {
    let v = &VECTORS[1];
    let (secret, nonce) = (
        secret_scalar(&v.secret_key),
        super::Scalar::decode_long(&[0x5a; 114]),
    );
    for low_order in [IDENTITY, ORDER_2, ORDER_4, ORDER_4_NEGATED] {
        let nonce_point = add_low_order(&nonce_point(&nonce), &low_order);
        let signature =
            sign_with_nonce_point(&secret, &nonce, &nonce_point, &v.public_key, v.message);
        assert_eq!(
            verify_both_ways(&signature, &v.public_key, v.message, Mode::Ed448, b""),
            Ok(())
        );
        assert_eq!(
            verify_both_ways(&signature, &v.public_key, b"other", Mode::Ed448, b""),
            Err(SignatureError::Verify)
        );
    }
}

#[test]
fn verify_treats_low_order_points_as_the_full_size_scalars_do() {
    let v = &VECTORS[1];
    let (secret, nonce) = (
        secret_scalar(&v.secret_key),
        super::Scalar::decode_long(&[0x5a; 114]),
    );
    let decoding = Err(SignatureError::InvalidSignatureRComponent);
    for (low_order, expected) in [
        (IDENTITY, decoding),
        (ORDER_2, decoding),
        (ORDER_4, Ok(())),
        (ORDER_4_NEGATED, Ok(())),
    ] {
        let signature = sign_with_nonce_point(
            &secret,
            &super::Scalar::ZERO,
            &low_order,
            &v.public_key,
            v.message,
        );
        assert_eq!(
            verify_both_ways(&signature, &v.public_key, v.message, Mode::Ed448, b""),
            expected
        );
    }

    let key_decoding = Err(SignatureError::InvalidPublicKeyBytes);
    for (low_order, expected) in [
        (IDENTITY, key_decoding),
        (ORDER_2, key_decoding),
        (ORDER_4, Ok(())),
        (ORDER_4_NEGATED, Ok(())),
    ] {
        let nonce_point = nonce_point(&nonce);
        let signature = sign_with_nonce_point(
            &super::Scalar::ZERO,
            &nonce,
            &nonce_point,
            &low_order,
            v.message,
        );
        assert_eq!(
            verify_both_ways(&signature, &low_order, v.message, Mode::Ed448, b""),
            expected
        );
        let other = sign_with_nonce_point(
            &super::Scalar::ONE,
            &nonce,
            &nonce_point,
            &low_order,
            v.message,
        );
        assert!(verify_both_ways(&other, &low_order, v.message, Mode::Ed448, b"").is_err());
    }
}

#[test]
fn a_context_of_one_byte_is_part_of_the_signature() {
    let v = &VECTORS[0];
    let with_context =
        raw_sign(&v.secret_key, &v.public_key, v.message, Mode::Ed448, b"a").unwrap();
    assert_ne!(with_context, v.signature);
    assert_eq!(
        raw_verify(&with_context, &v.public_key, v.message, Mode::Ed448, b"a"),
        Ok(())
    );
    assert_eq!(
        raw_verify(&with_context, &v.public_key, v.message, Mode::Ed448, b"b"),
        Err(SignatureError::Verify)
    );
}

#[test]
fn sign_rejects_a_public_key_of_another_private_key() {
    let (v, other) = (&VECTORS[0], &VECTORS[1]);
    assert_eq!(
        raw_sign(
            &v.secret_key,
            &other.public_key,
            v.message,
            Mode::Ed448,
            v.context
        ),
        Err(SignatureError::MismatchedPublicKey)
    );
    let hash = decaf_ed448_prehash_init();
    assert_eq!(
        raw_sign_prehash(&v.secret_key, &other.public_key, &hash, v.context),
        Err(SignatureError::MismatchedPublicKey)
    );
}

#[test]
fn a_context_of_256_bytes_is_rejected() {
    let v = &VECTORS[0];
    assert!(
        raw_sign(
            &v.secret_key,
            &v.public_key,
            v.message,
            Mode::Ed448,
            &[0; 255]
        )
        .is_ok()
    );
    assert_eq!(
        raw_sign(
            &v.secret_key,
            &v.public_key,
            v.message,
            Mode::Ed448,
            &[0; 256]
        ),
        Err(SignatureError::PrehashedContextLength)
    );
    assert_eq!(
        raw_verify(
            &v.signature,
            &v.public_key,
            v.message,
            Mode::Ed448,
            &[0; 256]
        ),
        Err(SignatureError::PrehashedContextLength)
    );
}

#[test]
fn the_debug_output_of_a_private_key_does_not_depend_on_its_value() {
    assert_eq!(
        format!("{:?}", PrivateKey([0x42; 57])),
        format!("{:?}", PrivateKey([0; 57]))
    );
    let keypair = Keypair::decaf_ed448_derive_keypair(&PrivateKey([0x42; 57]));
    let printed = format!("{keypair:?}");
    assert!(!printed.contains("66, 66"));
    assert!(printed.contains("EddsaPoint"));
}

#[cfg(feature = "zeroize")]
#[test]
fn the_hash_state_that_absorbs_a_private_key_is_cleared_on_drop() {
    fn is_cleared_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    is_cleared_on_drop::<shake::Shake256>();
}

#[cfg(feature = "zeroize")]
#[test]
fn zeroize_clears_a_key_pair_and_the_arithmetic_types() {
    use zeroize::Zeroize;

    use crate::{
        field::FieldElement,
        point::{Point, Precomputed},
        scalar::Scalar,
    };

    let mut keypair = Keypair::decaf_ed448_derive_keypair(&PrivateKey(VECTORS[0].secret_key));
    keypair.zeroize();
    assert_eq!(keypair.decaf_ed448_keypair_extract_private_key().0, [0; 57]);
    assert_eq!(keypair.decaf_ed448_keypair_extract_public_key().0, [0; 57]);

    let mut private_key = PrivateKey(VECTORS[0].secret_key);
    private_key.zeroize();
    assert_eq!(private_key.0, [0; 57]);

    let mut table = Precomputed::BASE;
    table.zeroize();
    assert!(bool::from(
        Point::precomputed_scalarmul(&table, &Scalar::ONE).point_eq(&Point::IDENTITY)
    ));

    let mut scalar = Scalar::ZERO.sub(&Scalar::ONE);
    scalar.zeroize();
    assert_eq!(scalar.encode(), [0; 56]);

    let mut element = FieldElement::ZERO.sub(&FieldElement::ONE);
    element.zeroize();
    assert_eq!(element.serialize(), [0; 56]);

    let mut point = Point::BASE;
    point.zeroize();
    for coordinate in [point.x, point.y, point.z, point.t] {
        assert_eq!(coordinate.serialize(), [0; 56]);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn signatures_verify(
        secret in prop::collection::vec(any::<u8>(), 57),
        message in prop::collection::vec(any::<u8>(), 0..200),
        context in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let mut secret_key = [0; 57];
        secret_key.copy_from_slice(&secret);
        let public_key = raw_public_key(&secret_key);
        let signature = raw_sign(&secret_key, &public_key, &message, Mode::Ed448, &context).unwrap();
        prop_assert_eq!(raw_verify(&signature, &public_key, &message, Mode::Ed448, &context), Ok(()));
    }

    #[test]
    fn verify_agrees_with_the_full_size_scalars(
        secret in any::<[u8; 57]>(),
        other_secret in any::<[u8; 57]>(),
        message in prop::collection::vec(any::<u8>(), 1..100),
        bit in 0usize..114 * 8,
        message_bit in any::<prop::sample::Index>(),
    ) {
        let (public_key, other_key) = (raw_public_key(&secret), raw_public_key(&other_secret));
        let signature = raw_sign(&secret, &public_key, &message, Mode::Ed448, b"").unwrap();
        prop_assert_eq!(verify_both_ways(&signature, &public_key, &message, Mode::Ed448, b""), Ok(()));

        let mut changed = signature;
        changed[bit / 8] ^= 1 << (bit % 8);
        prop_assert!(verify_both_ways(&changed, &public_key, &message, Mode::Ed448, b"").is_err());

        prop_assert_eq!(
            verify_both_ways(&signature, &other_key, &message, Mode::Ed448, b""),
            Err(SignatureError::Verify)
        );

        let mut other_message = message.clone();
        let index = message_bit.index(message.len() * 8);
        other_message[index / 8] ^= 1 << (index % 8);
        prop_assert_eq!(
            verify_both_ways(&signature, &public_key, &other_message, Mode::Ed448, b""),
            Err(SignatureError::Verify)
        );
    }

    #[test]
    fn converted_keys_form_an_x448_key_pair(secret in prop::collection::vec(any::<u8>(), 57)) {
        let mut secret_key = [0; 57];
        secret_key.copy_from_slice(&secret);
        let x_private = decaf_ed448_convert_private_key_to_x448(&PrivateKey(secret_key));
        let x_public = decaf_ed448_convert_public_key_to_x448(&decaf_ed448_derive_public_key(&PrivateKey(secret_key)));
        prop_assert_eq!(decaf_x448_derive_public_key(&x_private), x_public);
    }

    #[test]
    fn the_derived_point_is_the_decoding_of_the_public_key(
        secret in prop::collection::vec(any::<u8>(), 57),
    ) {
        let mut secret_key = [0; 57];
        secret_key.copy_from_slice(&secret);
        let (public_key, point) = derive_public_key_and_point(&PrivateKey(secret_key));
        let decoded = Point::point_decode_like_eddsa_and_mul_by_ratio(&public_key).unwrap();
        prop_assert!(bool::from(point.point_eq(&decoded)));
        prop_assert_eq!(public_key, decaf_ed448_derive_public_key(&PrivateKey(secret_key)));
    }
}
