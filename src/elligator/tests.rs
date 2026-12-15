mod vectors;

use proptest::prelude::*;

use crate::{
    point::Point,
    scalar::{SCALAR_SER_BYTES, Scalar},
};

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
fn from_hash_nonuniform_maps_zero_to_the_identity() {
    let p = Point::point_from_hash_nonuniform(&[0; 56]);
    assert!(bool::from(p.point_eq(&Point::IDENTITY)));
}

#[test]
fn invert_elligator_nonuniform_finds_the_preimages_of_the_identity() {
    let mut one = [0; 56];
    one[0] = 1;
    let minus_one = crate::field::FieldElement::ZERO
        .sub(&crate::field::FieldElement::ONE)
        .serialize();
    for ser in [[0; 56], one, minus_one] {
        let p = Point::point_from_hash_nonuniform(&ser);
        assert!(bool::from(p.point_eq(&Point::IDENTITY)));
        let is_recovered = (0..8u32).any(|hint| {
            let (recovered, is_found) = Point::IDENTITY.invert_elligator_nonuniform(hint);
            bool::from(is_found) && recovered == ser
        });
        assert!(is_recovered);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn from_hash_nonuniform_gives_a_valid_point_and_ignores_the_sign(ser in bytes56()) {
        let p = Point::point_from_hash_nonuniform(&ser);
        prop_assert!(bool::from(p.point_valid()));
        let (r0, _) = crate::field::FieldElement::deserialize(&ser, 0);
        let negated = crate::field::FieldElement::ZERO.sub(&r0).serialize();
        let q = Point::point_from_hash_nonuniform(&negated);
        prop_assert_eq!(p.point_encode(), q.point_encode());
    }

    #[test]
    fn invert_elligator_nonuniform_gives_preimages(p in point()) {
        let mut found = 0;
        let mut seen = [[0u8; 56]; 8];
        for hint in 0..8u32 {
            let (recovered, is_found) = p.invert_elligator_nonuniform(hint);
            let (same, is_same_found) = p.invert_elligator_nonuniform(hint | 8);
            prop_assert_eq!(bool::from(is_found), bool::from(is_same_found));
            prop_assert_eq!(recovered, same);
            if bool::from(is_found) {
                let q = Point::point_from_hash_nonuniform(&recovered);
                prop_assert_eq!(q.point_encode(), p.point_encode(), "hint {}", hint);
                prop_assert!(!seen[..found].contains(&recovered), "hint {}", hint);
                seen[found] = recovered;
                found += 1;
            }
        }
    }

    #[test]
    fn nonuniform_inputs_are_found_by_some_hint(ser in bytes56()) {
        let (r0, _) = crate::field::FieldElement::deserialize(&ser, 0);
        let canonical = r0.serialize();
        let p = Point::point_from_hash_nonuniform(&canonical);
        let is_recovered = (0..16u32).any(|hint| {
            let (recovered, is_found) = p.invert_elligator_nonuniform(hint);
            bool::from(is_found) && recovered == canonical
        });
        prop_assert!(is_recovered);
    }

    #[test]
    fn invert_elligator_uniform_gives_preimages(p in point(), second_half in bytes56()) {
        for hint in 0..16u32 {
            let (first_half, is_found) = p.invert_elligator_uniform(&second_half, hint);
            if bool::from(is_found) {
                let mut hashed_data = [0; 112];
                hashed_data[..56].copy_from_slice(&first_half);
                hashed_data[56..].copy_from_slice(&second_half);
                let q = Point::point_from_hash_uniform(&hashed_data);
                prop_assert_eq!(q.point_encode(), p.point_encode(), "hint {}", hint);
            }
        }
    }
}
