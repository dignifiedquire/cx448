//! X448 through the public interface.

#![allow(
    clippy::expect_used,
    reason = "the loader of the test vectors runs only inside tests"
)]

use std::fs::File;

use cx448::x448::{
    EphemeralSecret, PublicKey, StaticSecret, X448_BASEPOINT_BYTES, x448, x448_unchecked,
};
use hex_literal::hex;
use serde::Deserialize;

const ALICE_SECRET: [u8; 56] = hex!(
    "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d"
    "d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b"
);
const ALICE_PUBLIC: [u8; 56] = hex!(
    "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c"
    "22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0"
);
const BOB_SECRET: [u8; 56] = hex!(
    "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d"
    "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d"
);
const BOB_PUBLIC: [u8; 56] = hex!(
    "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430"
    "27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"
);
const SHARED: [u8; 56] = hex!(
    "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b"
    "b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d"
);

#[derive(Deserialize)]
struct TestFile {
    #[serde(rename(deserialize = "testGroups"))]
    groups: Vec<TestGroup>,
}

#[derive(Deserialize)]
struct TestGroup {
    tests: Vec<Test>,
}

#[derive(Deserialize)]
struct Test {
    #[serde(rename(deserialize = "tcId"))]
    id: usize,
    flags: Vec<Flag>,
    #[serde(with = "hex::serde")]
    public: Vec<u8>,
    #[serde(with = "hex::serde")]
    private: Vec<u8>,
    #[serde(with = "hex::serde")]
    shared: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
enum Flag {
    ZeroSharedSecret,
    #[serde(other)]
    Other,
}

fn load_tests() -> Vec<Test> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/thirdparty/wycheproof/testvectors_v1/x448_test.json"
    );
    let data_file = File::open(path)
        .expect("failed to open data file (try running `git submodule update --init`)");
    let file: TestFile = serde_json::from_reader(data_file).expect("invalid test JSON");
    file.groups.into_iter().flat_map(|g| g.tests).collect()
}

#[test]
fn key_agreement_matches_rfc_7748() {
    let alice = StaticSecret::from(ALICE_SECRET);
    let bob = StaticSecret::from(BOB_SECRET);
    let alice_public = PublicKey::from(&alice);
    let bob_public = PublicKey::from(&bob);
    assert_eq!(alice_public.as_bytes(), &ALICE_PUBLIC);
    assert_eq!(bob_public.as_bytes(), &BOB_PUBLIC);
    assert_eq!(alice.diffie_hellman(&bob_public).as_bytes(), &SHARED);
    assert_eq!(bob.diffie_hellman(&alice_public).as_bytes(), &SHARED);
    assert!(alice.diffie_hellman(&bob_public).was_contributory());
    assert_eq!(alice.as_bytes(), &ALICE_SECRET);
    assert_eq!(alice.as_ref(), ALICE_SECRET);
    assert_eq!(alice.to_bytes(), ALICE_SECRET);
    assert_eq!(alice.diffie_hellman(&bob_public).to_bytes(), SHARED);
    assert_eq!(alice.diffie_hellman(&bob_public).as_ref(), SHARED);
}

#[test]
fn the_function_matches_rfc_7748() {
    assert_eq!(x448(ALICE_SECRET, X448_BASEPOINT_BYTES), Some(ALICE_PUBLIC));
    assert_eq!(x448(ALICE_SECRET, BOB_PUBLIC), Some(SHARED));
    assert_eq!(x448_unchecked(BOB_SECRET, ALICE_PUBLIC), SHARED);
}

#[test]
fn four_times_the_group_order_as_scalar_gives_no_secret() {
    let scalar = hex!(
        "cc1361ad4a0ae38d543d1637ca09b38540da58bb266d3b11a78f28f3"
        "fdffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    );
    assert_eq!(x448(scalar, X448_BASEPOINT_BYTES), None);
    assert_eq!(x448_unchecked(scalar, X448_BASEPOINT_BYTES), [0; 56]);
}

#[test]
#[ignore = "a million calls take minutes in a release build and hours in a debug build"]
fn the_function_iterates_a_million_times_as_in_rfc_7748() {
    let mut k = X448_BASEPOINT_BYTES;
    let mut u = X448_BASEPOINT_BYTES;
    for _ in 0..1_000_000 {
        let out = x448_unchecked(k, u);
        u = k;
        k = out;
    }
    assert_eq!(
        k,
        hex!(
            "077f453681caca3693198420bbe515cae0002472519b3e67661a7e89"
            "cab94695c8f4bcd66e61b9b9c946da8d524de3d69bd9d9d66b997e37"
        )
    );
}

#[test]
fn public_key_from_bytes_checks_the_length() {
    assert!(PublicKey::from_bytes(&ALICE_PUBLIC).is_some());
    assert!(PublicKey::from_bytes(&ALICE_PUBLIC[..55]).is_none());
    assert!(PublicKey::from_bytes(&[ALICE_PUBLIC.as_slice(), &[0]].concat()).is_none());
    assert!(PublicKey::from_bytes_unchecked(&ALICE_PUBLIC[..55]).is_none());
}

#[test]
fn points_of_low_order_are_refused_exactly_where_wycheproof_expects_a_zero_secret() {
    let mut zero_cases = 0;
    for test in load_tests() {
        let private = <[u8; 56]>::try_from(test.private.as_slice()).unwrap();
        let Ok(public) = <[u8; 56]>::try_from(test.public.as_slice()) else {
            assert!(
                PublicKey::from_bytes(&test.public).is_none(),
                "tcId {}",
                test.id
            );
            continue;
        };
        let is_zero = test.flags.contains(&Flag::ZeroSharedSecret);
        zero_cases += usize::from(is_zero);

        assert_eq!(
            x448_unchecked(private, public).as_slice(),
            test.shared,
            "tcId {}",
            test.id
        );
        assert_eq!(
            PublicKey::from_bytes(&public).is_none(),
            is_zero,
            "tcId {}",
            test.id
        );
        assert_eq!(x448(private, public).is_none(), is_zero, "tcId {}", test.id);

        let unchecked = PublicKey::from_bytes_unchecked(&public).unwrap();
        let shared = StaticSecret::from(private).diffie_hellman(&unchecked);
        assert_eq!(shared.was_contributory(), !is_zero, "tcId {}", test.id);
    }
    assert!(zero_cases > 0);
}

#[cfg(feature = "rand_core")]
#[test]
fn generated_keys_agree() {
    use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
    use cx448::Generate;

    let mut rng = ChaCha8Rng::from_seed([7; 32]);
    let ephemeral = EphemeralSecret::generate_from_rng(&mut rng);
    let recipient = StaticSecret::generate_from_rng(&mut rng);
    let ephemeral_public = PublicKey::from(&ephemeral);
    let recipient_public = PublicKey::from(&recipient);
    assert_ne!(ephemeral_public, recipient_public);
    assert_eq!(
        ephemeral.diffie_hellman(&recipient_public).as_bytes(),
        recipient.diffie_hellman(&ephemeral_public).as_bytes()
    );
}

#[cfg(feature = "rand_core")]
#[test]
fn generated_secrets_are_the_next_56_bytes_of_the_generator() {
    use chacha20::{
        ChaCha8Rng,
        rand_core::{Rng, SeedableRng},
    };
    use cx448::Generate;

    let mut rng = ChaCha8Rng::from_seed([8; 32]);
    let mut copy = ChaCha8Rng::from_seed([8; 32]);
    let mut drawn = [[0; 56]; 4];
    for bytes in &mut drawn {
        copy.fill_bytes(bytes);
    }
    assert_ne!(drawn[0], drawn[1]);
    assert_ne!(drawn[2], drawn[3]);

    for bytes in &drawn[..2] {
        let secret = StaticSecret::generate_from_rng(&mut rng);
        assert_eq!(secret.to_bytes(), *bytes);
    }
    for bytes in &drawn[2..] {
        let secret = EphemeralSecret::generate_from_rng(&mut rng);
        assert_eq!(
            PublicKey::from(&secret),
            PublicKey::from(&StaticSecret::from(*bytes))
        );
    }
}

#[cfg(feature = "rand_core")]
#[test]
fn the_debug_output_of_a_generated_secret_does_not_depend_on_its_value() {
    use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
    use cx448::Generate;

    let mut rng = ChaCha8Rng::from_seed([9; 32]);
    assert_eq!(
        format!("{:?}", EphemeralSecret::generate_from_rng(&mut rng)),
        format!("{:?}", EphemeralSecret::generate_from_rng(&mut rng))
    );
    assert_eq!(
        format!("{:?}", StaticSecret::generate_from_rng(&mut rng)),
        format!("{:?}", StaticSecret::generate_from_rng(&mut rng))
    );
}

#[cfg(feature = "zeroize")]
#[test]
fn zeroize_clears_a_secret_key_and_a_shared_secret() {
    use zeroize::Zeroize;

    let mut secret = StaticSecret::from(ALICE_SECRET);
    let mut shared = secret.diffie_hellman(&PublicKey::from_bytes(&BOB_PUBLIC).unwrap());
    assert_eq!(shared.as_bytes(), &SHARED);
    secret.zeroize();
    shared.zeroize();
    assert_eq!(secret.to_bytes(), [0; 56]);
    assert_eq!(shared.to_bytes(), [0; 56]);
}

#[test]
fn secrets_do_not_print_their_bytes() {
    let secret = StaticSecret::from([0x42; 56]);
    let shared = secret.diffie_hellman(&PublicKey::from(&secret));
    let printed = format!("{secret:?} {shared:?}");
    assert!(!printed.contains("42") && !printed.contains("66"));
    let _: Option<EphemeralSecret> = None;
}
