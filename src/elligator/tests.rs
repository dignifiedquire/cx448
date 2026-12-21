mod vectors;

use hex_literal::hex;
use proptest::prelude::*;

use super::Hint;
use crate::{
    field::FieldElement,
    point::Point,
    scalar::{SCALAR_SER_BYTES, Scalar},
};

/// The vectors `elligator_examples<Ed448Goldilocks>` of libdecaf, `test/ristretto_vectors.inc.cxx`.
const FROM_NONUNIFORM_BYTES: [([u8; 56], [u8; 56]); 16] = [
    (
        hex!(
            "2d86a142338de274806354c43e29af705aa9a1893e6fd3ee2e9522c9"
            "ceb40be2441bac8a4f780643438925d79146988b1ca112da714de92a"
        ),
        hex!(
            "a6993b5a6cbb40716eb2afa153052775d255ff2f644e2f9132b404fc"
            "806808094043f7a2e47c0ad9272f53332d21f40770d660a8f1f1ed23"
        ),
    ),
    (
        hex!(
            "ee798ee086de1f5a57a2ca28db8451d306cbb9ee2227c497f4a67a69"
            "06d7ebbc7aa85f946ff9dff79e1b7e88d97e3ad4a4e0a12032323ab7"
        ),
        hex!(
            "de6a9282ee9f8fa9b02ca95ed4bf7f87b71fc364bc75d571f2e9a707"
            "f71666b2df0655f2002e1c84239eed70ded8a692af39520338c7c9ef"
        ),
    ),
    (
        hex!(
            "2e1b1093b3477597664649b0b7c6ac1f9bb75dd9fdb50896cbaa0615"
            "c525436d6254ec13d9190ea425e5ba80eefc259bcd1e2a5af00e8a9e"
        ),
        hex!(
            "02510b4c16a701a16882b51ec5d14e25185b7a8cd312c3cfc07c1100"
            "40d001ad590ad72dc30774d82b1a91b9e36c423e937d264b2d99d6b6"
        ),
    ),
    (
        hex!(
            "8a593fb99c04b5c050c90dc790936589415b9bd6783d9e925e634b87"
            "814fd1da2a36cd8045bb6c36d67eb82c178401356be840429c780c70"
        ),
        hex!(
            "9c647b771c288264e80fc8114c58db46e8f0666c10d7f56ba856ae67"
            "092aa88c4216652e6a129c1b4090caabe39afd352be4dc4099819c59"
        ),
    ),
    (
        hex!(
            "80b25ffcfbd80b83a786c1076d3a23d85049fd4c519192a7d1e85238"
            "936e1c092215c80b2d9dd13d8849829d7f6a382a5ace05166e4b085b"
        ),
        hex!(
            "06e91629ce93486ad3a7e729f01c4d294a4bdeefaf483204c167dfe8"
            "f0c9d232506fa521f5300e19a0004324508b390a6f25814fc8683aa4"
        ),
    ),
    (
        hex!(
            "c1157732c6d2baf448887a1c4a2a90b40b07840ff962da1f7191058c"
            "b937dfe5ceb25e344e33fc9df0c68e99cb3507aafeb9a6c96675bbf1"
        ),
        hex!(
            "681177b076c9e553c7e57a22e7590596e3482de23f2855a8af82cc51"
            "6c52a93735ed3dde91b8210bad64b17d0c1d7c14ccc1526cc4140f11"
        ),
    ),
    (
        hex!(
            "a5509877a2bbe80d07c23b26467385f97c16be4882400f31800e15dd"
            "439e523443cf94688859b762643d64beda91f750ac6e0016afafd309"
        ),
        hex!(
            "6805631c06f6d0b5ccf71fea2e4cdf3ea3104a44a821205a25014c9a"
            "17ac4333bbf6bb289b4257ccd7f7bb11e5c4ddd86da95319dc47044d"
        ),
    ),
    (
        hex!(
            "bd9be4e92093cf244079a6ff63ad01e19cae6d8065ed83bb052e14e2"
            "39048e3b8aeb90e935bebe29241e344dc90d31d04e99d6a1adca8b38"
        ),
        hex!(
            "4c0e8930ee39f2a743d179745b4c940ff58f53995732313d7ee78ca2"
            "deca42a48f0040c79a7ed547000b208b9594cec4e3e9df5c0138b8aa"
        ),
    ),
    (
        hex!(
            "c35efbe1abee01f9e45e0384fa2f943a6e8f5611864b555f186c7cf8"
            "e34cc627cba585fbcfc42684eb30be62235c1e10e882ca4219a8c485"
        ),
        hex!(
            "48c33a476605fe0fbb33d37b672aac14d7c62b8456d277608fc2906d"
            "03871d3959dd4a4cafabe7c25b6f59c9a9d17c724d97555298c9df3f"
        ),
    ),
    (
        hex!(
            "3c300fedd9866f6afabc143e1f730af6eadac0207e008888b6eb79a2"
            "f7e6e67ed01e71af64777b90bf610a5e36cad0cd88ef883a9b6ab813"
        ),
        hex!(
            "0a0c089d505d30d1ce91cf3696ca7610a4e54af6f605cd68ff303cb5"
            "0bbdbab9903651ed6bdc35f2a80bc764e350f8a23f7003dcd3aa364f"
        ),
    ),
    (
        hex!(
            "11f82f21e4616436e69ed8e35703cccd1f65aa75f07e8afaa33529cc"
            "2258eb2b0fb182710ffc67d1e0d0de373d4fd2d5b17b58b3c7d47312"
        ),
        hex!(
            "56213f803979ce0033a2aa9bccb8513b820b1552e81475864a48fe60"
            "e92273a8f2e57a77b81af1746e42e647ccc6fa54e0d07cdd3376c239"
        ),
    ),
    (
        hex!(
            "3dbdcf91e835a830fd8af9c69dc13066df1e24448b9178a099bb0757"
            "3efec48eab2c119bcbbb828d20c1647d4231dfeb9bd086f26db77e71"
        ),
        hex!(
            "f48fa882b52f79f18f33acfc23715e8f3e6ccf8ea87a3fc071cdb1eb"
            "d296f29e831578a921291d3c801352594596a17d2768e2c28632137d"
        ),
    ),
    (
        hex!(
            "ac8bf3020a1c733a591092b67a3223ca2fab6453d225ba832e34d0c4"
            "bfca952be32d3976ca738c5ab3ddc9c7627078418372db770f17b55c"
        ),
        hex!(
            "aa3b6c33c27a5a25f9452030567332e1705bdf7245efd898602ccf79"
            "934ca740ed8a12c7ee821e9922521ab8bfca3a1db916e46678c51f81"
        ),
    ),
    (
        hex!(
            "f6c55d6b4697d6f83d6eccc4db2f72f8f2f67e7524ff91d6f6c8a756"
            "ab03967a64894271e71e71d895729f0631fd7c0de1c273c090924323"
        ),
        hex!(
            "ba1cfdca844f16716a77ba747a1f46d29ffa903a74e5f214fbef0667"
            "677dcf9bb02af7e34d2702eadbbe80ebcf944c2a542a983559d9248a"
        ),
    ),
    (
        hex!(
            "9b300376a4b95ea2024bdbd97a9693c3f60ae0bbdbdafc4709278b65"
            "34c8a2d5ff9bb3d210d949d5bf094919b90d2f0ff982ed927995dc60"
        ),
        hex!(
            "50dfb7e79292f3b04e0d5c738af2bac6dadf00e5377bbfc1e713e1da"
            "5fa1a3c2fd4b10810d99cf8fca91373e478a84abcd65dff9273c13f1"
        ),
    ),
    (
        hex!(
            "90957d597810b27b849a691f5d27d548963d354ae9e29ad59a230a15"
            "5aaa6fe7c54c82d50814d8fdcd2d3bb1e553a841f971d724a4647aba"
        ),
        hex!(
            "e4e1a48d1d72e2723b0909f97fcd570ddf8cdc47df6dfa6a8d67454f"
            "6b446dbff3411c571cf0771406f68cb9a3403470d636e5a6ce1b84cc"
        ),
    ),
];

/// The input `elli_patho_448` of libdecaf, `test/vectors.inc.cxx`.
const PATHOLOGICAL_INPUT: [u8; 56] = hex!(
    "14f0705841c7f9a5fa2c7d870789e86163e8c8dc062d398f18831ec6"
    "8c6d7324d4b3d3e1f3518cee657988c10bcf8ea586a92ec917689b20"
);

fn point() -> impl Strategy<Value = Point> {
    prop_oneof![
        8 => prop::collection::vec(any::<u8>(), SCALAR_SER_BYTES)
            .prop_map(|v| Point::BASE.point_scalarmul(&Scalar::decode_long(&v))),
        1 => Just(Point::IDENTITY),
        1 => Just(Point::BASE),
    ]
}

fn bytes56() -> impl Strategy<Value = [u8; 56]> {
    prop_oneof![
        8 => prop::collection::vec(any::<u8>(), 56).prop_map(|v| {
            let mut out = [0; 56];
            out.copy_from_slice(&v);
            out
        }),
        1 => Just([0; 56]),
        1 => Just([0xff; 56]),
    ]
}

#[test]
fn from_hash_uniform_matches_rfc_9496() {
    for (input, expected) in vectors::FROM_UNIFORM_BYTES {
        let p = Point::point_from_hash_uniform(&input);
        assert!(bool::from(p.point_valid()));
        assert_eq!(p.point_encode(), expected);
    }
}

#[test]
fn from_hash_nonuniform_matches_libdecaf() {
    for (input, expected) in FROM_NONUNIFORM_BYTES {
        let p = Point::point_from_hash_nonuniform(&input);
        assert!(bool::from(p.point_valid()));
        assert_eq!(p.point_encode(), expected);
    }
}

#[test]
fn from_hash_nonuniform_maps_zero_to_the_identity() {
    let p = Point::point_from_hash_nonuniform(&[0; 56]);
    assert!(bool::from(p.point_eq(&Point::IDENTITY)));
}

#[test]
fn invert_elligator_nonuniform_finds_the_preimages_of_the_identity() {
    let mut one = [0; 56];
    one[0] = 1;
    let minus_one = FieldElement::ZERO
        .sub(&FieldElement::ONE)
        .serialize();
    for ser in [[0; 56], one, minus_one] {
        let p = Point::point_from_hash_nonuniform(&ser);
        assert!(bool::from(p.point_eq(&Point::IDENTITY)));
        let is_recovered = Hint::ALL.iter().any(|hint| {
            let recovered: Option<[u8; 56]> =
                Point::IDENTITY.invert_elligator_nonuniform(*hint).into();
            recovered == Some(ser)
        });
        assert!(is_recovered);
    }
}

#[test]
fn invert_elligator_nonuniform_recovers_the_pathological_input() {
    let p = Point::point_from_hash_nonuniform(&PATHOLOGICAL_INPUT);
    assert!(bool::from(p.point_valid()));
    let mut is_recovered = false;
    for hint in Hint::ALL {
        let recovered: Option<[u8; 56]> = p.invert_elligator_nonuniform(hint).into();
        if let Some(recovered) = recovered {
            let q = Point::point_from_hash_nonuniform(&recovered);
            assert_eq!(q.point_encode(), p.point_encode(), "hint {hint:?}");
            is_recovered |= recovered == PATHOLOGICAL_INPUT;
        }
    }
    assert!(is_recovered);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn from_hash_nonuniform_gives_a_valid_point_and_ignores_the_sign(ser in bytes56()) {
        let p = Point::point_from_hash_nonuniform(&ser);
        prop_assert!(bool::from(p.point_valid()));
        let r0 = FieldElement::deserialize_reduce(&ser);
        let negated = FieldElement::ZERO.sub(&r0).serialize();
        let q = Point::point_from_hash_nonuniform(&negated);
        prop_assert_eq!(p.point_encode(), q.point_encode());
    }

    #[test]
    fn invert_elligator_nonuniform_gives_preimages(p in point()) {
        let mut found = 0;
        let mut seen = [[0u8; 56]; 8];
        for hint in Hint::ALL {
            let recovered: Option<[u8; 56]> = p.invert_elligator_nonuniform(hint).into();
            if let Some(recovered) = recovered {
                let q = Point::point_from_hash_nonuniform(&recovered);
                prop_assert_eq!(q.point_encode(), p.point_encode(), "hint {:?}", hint);
                prop_assert!(!seen[..found].contains(&recovered), "hint {:?}", hint);
                seen[found] = recovered;
                found += 1;
            }
        }
    }

    #[test]
    fn invert_elligator_nonuniform_ignores_torque_and_pscale(
        ser in prop_oneof![8 => bytes56(), 1 => Just(PATHOLOGICAL_INPUT)],
        is_torqued in any::<bool>(),
        factor in bytes56(),
    ) {
        let p = Point::point_from_hash_nonuniform(&ser);
        let torqued = if is_torqued { p.point_debugging_torque() } else { p };
        let scaled = torqued.point_debugging_pscale(&factor);
        for hint in Hint::ALL {
            let expected: Option<[u8; 56]> = p.invert_elligator_nonuniform(hint).into();
            let recovered: Option<[u8; 56]> = scaled.invert_elligator_nonuniform(hint).into();
            prop_assert_eq!(recovered, expected, "hint {:?}", hint);
        }
    }

    #[test]
    fn nonuniform_inputs_are_found_by_some_hint(ser in bytes56()) {
        let r0 = FieldElement::deserialize_reduce(&ser);
        let canonical = r0.serialize();
        let p = Point::point_from_hash_nonuniform(&canonical);
        let is_recovered = Hint::ALL.iter().any(|hint| {
            let recovered: Option<[u8; 56]> = p.invert_elligator_nonuniform(*hint).into();
            recovered == Some(canonical)
        });
        prop_assert!(is_recovered);
    }

    #[test]
    fn invert_elligator_uniform_gives_preimages(p in point(), second_half in bytes56()) {
        for hint in Hint::ALL {
            let first_half: Option<[u8; 56]> =
                p.invert_elligator_uniform(&second_half, hint).into();
            if let Some(first_half) = first_half {
                let mut hashed_data = [0; 112];
                hashed_data[..56].copy_from_slice(&first_half);
                hashed_data[56..].copy_from_slice(&second_half);
                let q = Point::point_from_hash_uniform(&hashed_data);
                prop_assert_eq!(q.point_encode(), p.point_encode(), "hint {:?}", hint);
            }
        }
    }
}
