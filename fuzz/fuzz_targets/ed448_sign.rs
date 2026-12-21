//! Ed448 key derivation, signing in both modes and the conversion of keys to X448.
#![no_main]

use cx448::{
    SignatureError, SigningKey,
    hazmat::{
        eddsa::{
            Keypair, Mode, PrivateKey, decaf_ed448_convert_private_key_to_x448,
            decaf_ed448_derive_public_key, decaf_ed448_prehash_init, decaf_ed448_sign,
            decaf_ed448_sign_prehash, decaf_ed448_verify, decaf_ed448_verify_prehash,
            derive_public_key_and_point,
        },
        point::{EddsaPoint, decaf_ed448_convert_public_key_to_x448},
    },
    shake::digest::Update,
};
use cx448_fuzz::{input::Input, libdecaf};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    let seed: [u8; 57] = input.bytes();
    let flags = input.byte();
    let context_len = usize::from(input.byte());
    let context = input.take(context_len);
    let message = input.rest();
    let is_prehashed = flags & 1 == 1;
    let mode = if is_prehashed {
        Mode::Ed448ph
    } else {
        Mode::Ed448
    };

    let privkey = PrivateKey::from(seed);
    let c_keypair = libdecaf::Keypair::decaf_ed448_derive_keypair(&seed);
    let keypair = Keypair::decaf_ed448_derive_keypair(&privkey);
    let c_pubkey = libdecaf::ed448_derive_public_key(&seed);
    let pubkey = decaf_ed448_derive_public_key(&privkey);
    assert_eq!(&pubkey.0, &c_pubkey, "decaf_ed448_derive_public_key");
    assert_eq!(
        &keypair.decaf_ed448_keypair_extract_public_key().0,
        &c_keypair.decaf_ed448_keypair_extract_public_key(),
        "decaf_ed448_keypair_extract_public_key"
    );
    assert_eq!(
        keypair.decaf_ed448_keypair_extract_private_key().as_bytes(),
        &c_keypair.decaf_ed448_keypair_extract_private_key(),
        "decaf_ed448_keypair_extract_private_key"
    );

    // libdecaf returns the key alone, so its decoder gives the expected point.
    let (pubkey_too, point) = derive_public_key_and_point(&privkey);
    let (c_point, _) = libdecaf::Point::point_decode_like_eddsa_and_mul_by_ratio(&c_pubkey);
    assert_eq!(&pubkey_too.0, &c_pubkey, "derive_public_key_and_point key");
    assert_eq!(
        &point.point_encode(),
        &c_point.point_encode(),
        "derive_public_key_and_point point"
    );

    let bytes = |signature: Result<cx448::hazmat::eddsa::Signature, SignatureError>| {
        signature
            .expect("a context of at most 255 bytes and the matching key sign")
            .to_bytes()
    };
    let c_signature = libdecaf::ed448_sign(&seed, &c_pubkey, message, is_prehashed, context);
    let signature = decaf_ed448_sign(&privkey, &pubkey, message, mode, context);
    assert_eq!(&bytes(signature), &c_signature, "decaf_ed448_sign");
    assert_eq!(
        &bytes(keypair.decaf_ed448_keypair_sign(message, mode, context)),
        &c_keypair.decaf_ed448_keypair_sign(message, is_prehashed, context),
        "decaf_ed448_keypair_sign"
    );
    assert!(
        libdecaf::ed448_verify(&c_signature, &c_pubkey, message, is_prehashed, context),
        "decaf_ed448_verify: libdecaf rejects the signature {c_signature:02x?}"
    );
    assert!(
        decaf_ed448_verify(
            &signature.expect("checked above"),
            &pubkey,
            message,
            mode,
            context
        )
        .is_ok(),
        "decaf_ed448_verify: cx448 rejects the signature {c_signature:02x?}"
    );

    let mut hash = decaf_ed448_prehash_init();
    hash.update(message);
    let c_signature = c_keypair.decaf_ed448_keypair_sign_prehash(message, context);
    let signature = decaf_ed448_sign_prehash(&privkey, &pubkey, &hash, context);
    assert_eq!(&bytes(signature), &c_signature, "decaf_ed448_sign_prehash");
    assert_eq!(
        &bytes(keypair.decaf_ed448_keypair_sign_prehash(&hash, context)),
        &c_signature,
        "decaf_ed448_keypair_sign_prehash"
    );
    assert!(
        libdecaf::ed448_verify_prehash(&c_signature, &c_pubkey, message, context),
        "decaf_ed448_verify_prehash: libdecaf rejects the signature {c_signature:02x?}"
    );
    assert!(
        decaf_ed448_verify_prehash(&signature.expect("checked above"), &pubkey, &hash, context)
            .is_ok(),
        "decaf_ed448_verify_prehash: cx448 rejects the signature {c_signature:02x?}"
    );

    let signing_key = SigningKey::from(&seed);
    assert_eq!(
        &signing_key.verifying_key().to_bytes(),
        &c_pubkey,
        "SigningKey::verifying_key"
    );
    assert_eq!(
        &signing_key
            .sign_ctx(context, message)
            .expect("the context fits")
            .to_bytes(),
        &c_keypair.decaf_ed448_keypair_sign(message, false, context),
        "SigningKey::sign_ctx"
    );
    assert_eq!(
        &signing_key
            .sign_prehashed(context, &hash)
            .expect("the context fits")
            .to_bytes(),
        &c_signature,
        "SigningKey::sign_prehashed"
    );

    assert_eq!(
        decaf_ed448_convert_private_key_to_x448(&privkey).as_bytes(),
        &libdecaf::ed448_convert_private_key_to_x448(&seed),
        "decaf_ed448_convert_private_key_to_x448"
    );
    assert_eq!(
        &decaf_ed448_convert_public_key_to_x448(&pubkey).0,
        &libdecaf::ed448_convert_public_key_to_x448(&c_pubkey),
        "decaf_ed448_convert_public_key_to_x448"
    );

    // The two intended differences. libdecaf aborts on a public key of another private key,
    // and cannot be given a context of more than 255 bytes.
    let mut other = pubkey.0;
    other[usize::from(flags >> 1) % 57] ^= 1 << (context_len % 8);
    assert_eq!(
        decaf_ed448_sign(&privkey, &EddsaPoint(other), message, mode, context),
        Err(SignatureError::MismatchedPublicKey)
    );
    assert_eq!(
        decaf_ed448_sign(&privkey, &pubkey, message, mode, &[flags; 256]),
        Err(SignatureError::PrehashedContextLength)
    );
});
