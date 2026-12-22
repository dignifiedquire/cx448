use hex_literal::hex;
use proptest::prelude::*;
use subtle::ConstantTimeEq;

use super::{AffinePoint, CompressedEdwardsY, EdwardsPoint, MontgomeryPoint};
use crate::{
    field::FieldElement,
    point::{Point, Precomputed, XPrivateKey, decaf_x448_derive_public_key},
    scalar::Scalar,
    scalars::EdwardsScalar,
};

// The points of low order, `ED448_TORSION_SUBGROUP` of noble-curves.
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

fn scalar() -> impl Strategy<Value = EdwardsScalar> {
    prop_oneof![
        8 => prop::collection::vec(any::<u8>(), 114)
            .prop_map(|v| EdwardsScalar::from_bytes_mod_order_slice(&v)),
        1 => Just(EdwardsScalar::ZERO),
        1 => Just(EdwardsScalar::ONE),
        1 => Just(EdwardsScalar::ZERO - EdwardsScalar::ONE),
    ]
}

fn torsion() -> impl Strategy<Value = EdwardsPoint> {
    prop_oneof![
        Just(IDENTITY),
        Just(ORDER_2),
        Just(ORDER_4),
        Just(ORDER_4_NEGATED)
    ]
    .prop_map(|bytes| {
        CompressedEdwardsY(bytes)
            .decompress_unchecked()
            .unwrap()
            .to_edwards()
    })
}

fn point() -> impl Strategy<Value = EdwardsPoint> {
    (scalar(), torsion()).prop_map(|(s, t)| EdwardsPoint::GENERATOR * s + t)
}

fn is_on_curve(p: &EdwardsPoint) -> bool {
    let (xx, yy, zz, tt) = (p.x.sqr(), p.y.sqr(), p.z.sqr(), p.t.sqr());
    let equation = xx.add(&yy).eq(&zz.add(&tt.mulw::<{ super::EDWARDS_D }>()));
    let product = p.x.mul(&p.y).eq(&p.z.mul(&p.t));
    bool::from(equation & product)
}

fn small(n: u64) -> EdwardsScalar {
    EdwardsScalar(Scalar::set_unsigned(n))
}

#[test]
fn the_generator_is_the_point_of_rfc_8032() {
    assert!(is_on_curve(&EdwardsPoint::GENERATOR));
    assert_eq!(
        EdwardsPoint::GENERATOR.compress(),
        CompressedEdwardsY::GENERATOR
    );
    assert_eq!(AffinePoint::GENERATOR.to_edwards(), EdwardsPoint::GENERATOR);
    assert!(bool::from(EdwardsPoint::GENERATOR.is_torsion_free()));
    assert_eq!(
        CompressedEdwardsY::GENERATOR.decompress().unwrap(),
        AffinePoint::GENERATOR
    );
}

#[test]
fn the_identity_encodes_as_y_equal_to_one() {
    assert_eq!(EdwardsPoint::IDENTITY.compress().0, IDENTITY);
    assert_eq!(CompressedEdwardsY::IDENTITY.0, IDENTITY);
    assert_eq!(EdwardsPoint::default(), EdwardsPoint::IDENTITY);
    assert_eq!(
        CompressedEdwardsY::IDENTITY.decompress().unwrap(),
        AffinePoint::IDENTITY
    );
}

#[test]
fn points_of_low_order_decode_only_unchecked() {
    for (bytes, order) in [(ORDER_2, 2), (ORDER_4, 4), (ORDER_4_NEGATED, 4)] {
        let compressed = CompressedEdwardsY(bytes);
        assert!(bool::from(compressed.decompress().is_none()));
        let point = compressed.decompress_unchecked().unwrap().to_edwards();
        assert!(is_on_curve(&point));
        assert!(!bool::from(point.is_torsion_free()));
        assert_eq!(point.compress(), compressed);
        assert_eq!(point * small(order), EdwardsPoint::IDENTITY);
        assert_ne!(point * small(order - 1), EdwardsPoint::IDENTITY);
    }
}

#[test]
fn invalid_encodings_do_not_decode() {
    let mut one_plus_modulus = [0; 56];
    one_plus_modulus[28..].fill(0xff);
    assert_eq!(
        FieldElement::deserialize_reduce(&one_plus_modulus).serialize()[..],
        IDENTITY[..56]
    );
    let mut non_canonical_y = [0; 57];
    non_canonical_y[..56].copy_from_slice(&one_plus_modulus);
    let mut high_bits = IDENTITY;
    high_bits[56] = 0x01;
    let mut negative_zero = IDENTITY;
    negative_zero[56] = 0x80;
    // y = 2 gives an x^2 that has no square root.
    let mut off_curve = [0; 57];
    off_curve[0] = 2;
    for bytes in [non_canonical_y, high_bits, negative_zero, off_curve] {
        assert!(bool::from(
            CompressedEdwardsY(bytes).decompress_unchecked().is_none()
        ));
    }
}

#[test]
fn the_generator_maps_to_the_base_point_of_x448() {
    assert_eq!(
        EdwardsPoint::GENERATOR.to_montgomery(),
        MontgomeryPoint::GENERATOR
    );
    assert_eq!(EdwardsPoint::IDENTITY.to_montgomery().0, [0; 56]);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn multiples_of_the_generator_match_the_keys_of_ed448(s in scalar()) {
        // The key generation of libdecaf divides by the ratio of its encoding first.
        let expected = Point::precomputed_scalarmul(&Precomputed::BASE, &s.0.halve().halve())
            .point_mul_by_ratio_and_encode_like_eddsa();
        prop_assert_eq!((EdwardsPoint::GENERATOR * s).compress().0, expected.0);
    }

    #[test]
    fn multiples_of_the_generator_map_to_the_keys_of_x448(bytes in any::<[u8; 32]>()) {
        let mut key = [0; 56];
        key[..32].copy_from_slice(&bytes);
        key[0] &= 0xfc;
        key[55] |= 0x80;
        let expected = decaf_x448_derive_public_key(&XPrivateKey(key));
        let s = EdwardsScalar::from_bytes_mod_order_slice(&key);
        prop_assert_eq!((EdwardsPoint::GENERATOR * s).to_montgomery().0, expected.0);
    }

    #[test]
    fn the_group_law_holds_on_the_whole_group(p in point(), q in point(), r in point()) {
        prop_assert!(is_on_curve(&(p + q)));
        prop_assert!(is_on_curve(&p.double()));
        prop_assert_eq!(p + q, q + p);
        prop_assert_eq!((p + q) + r, p + (q + r));
        prop_assert_eq!(p + EdwardsPoint::IDENTITY, p);
        prop_assert_eq!(p - p, EdwardsPoint::IDENTITY);
        prop_assert_eq!(p + (-p), EdwardsPoint::IDENTITY);
        prop_assert_eq!(p.double(), p + p);
        prop_assert_eq!(p - q, p + (-q));
        prop_assert_eq!([p, q, r].iter().sum::<EdwardsPoint>(), p + q + r);
    }

    #[test]
    fn multiplication_counts_additions_with_torsion(p in point(), n in 0u64..40) {
        let mut expected = EdwardsPoint::IDENTITY;
        for _ in 0..n {
            expected += p;
        }
        prop_assert_eq!(p * small(n), expected);
    }

    #[test]
    fn multiplication_distributes_over_the_scalars(a in scalar(), b in scalar()) {
        let g = EdwardsPoint::GENERATOR;
        prop_assert_eq!(g * (a + b), g * a + g * b);
        prop_assert_eq!(g * (a * b), (g * a) * b);
        prop_assert_eq!(a * g, g * a);
        let mut assigned = g;
        assigned *= a;
        prop_assert_eq!(assigned, g * a);
    }

    #[test]
    fn only_the_subgroup_is_torsion_free(s in scalar(), t in torsion()) {
        let p = EdwardsPoint::GENERATOR * s;
        prop_assert!(bool::from(p.is_torsion_free()));
        let is_identity = bool::from(t.is_identity());
        prop_assert_eq!(bool::from((p + t).is_torsion_free()), is_identity);
    }

    #[test]
    fn encodings_round_trip(p in point()) {
        let compressed = p.compress();
        let decoded = compressed.decompress_unchecked().unwrap();
        prop_assert_eq!(decoded.to_edwards(), p);
        prop_assert_eq!(decoded, p.to_affine());
        prop_assert_eq!(decoded.compress(), compressed);
        prop_assert_eq!(
            bool::from(compressed.decompress().is_some()),
            bool::from(p.is_torsion_free())
        );
        let x = FieldElement::deserialize(&decoded.x()).unwrap();
        prop_assert_eq!(compressed.0[56] >> 7, x.lobit().unwrap_u8());
        prop_assert_eq!(&compressed.0[..56], &decoded.y()[..]);
    }

    #[test]
    fn equality_ignores_the_coordinates(p in point(), q in point()) {
        let same = p.to_affine().to_edwards();
        prop_assert!(bool::from(p.ct_eq(&same)));
        prop_assert_eq!(p == q, p.compress() == q.compress());
    }
}

fn low_order(bytes: [u8; 57]) -> EdwardsPoint {
    CompressedEdwardsY(bytes)
        .decompress_unchecked()
        .unwrap()
        .to_edwards()
}

#[test]
fn a_subgroup_point_is_never_outside_the_subgroup() {
    use super::subgroup::EdwardsSubgroupPoint;

    assert_eq!(
        EdwardsSubgroupPoint::new(EdwardsPoint::GENERATOR).unwrap(),
        EdwardsSubgroupPoint::GENERATOR
    );
    assert_eq!(
        EdwardsPoint::from(EdwardsSubgroupPoint::GENERATOR),
        EdwardsPoint::GENERATOR
    );
    assert_eq!(
        EdwardsSubgroupPoint::default(),
        EdwardsSubgroupPoint::IDENTITY
    );

    for bytes in [ORDER_2, ORDER_4, ORDER_4_NEGATED] {
        let torsion = low_order(bytes);
        let mixed = EdwardsPoint::GENERATOR + torsion;
        for point in [torsion, mixed] {
            assert!(bool::from(EdwardsSubgroupPoint::new(point).is_none()));
            assert!(bool::from(
                EdwardsSubgroupPoint::decompress(&point.compress()).is_none()
            ));
        }
        assert!(bool::from(
            EdwardsSubgroupPoint::from_cleared_cofactor(&torsion).is_identity()
        ));
        assert_eq!(
            EdwardsPoint::from(EdwardsSubgroupPoint::from_cleared_cofactor(&mixed)),
            EdwardsPoint::GENERATOR * small(4)
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn the_scalars_act_as_a_field_only_on_the_subgroup(a in scalar(), b in scalar()) {
        use super::subgroup::EdwardsSubgroupPoint;

        let g = EdwardsSubgroupPoint::GENERATOR;
        prop_assert_eq!((g * a) * b, g * (a * b));
        prop_assert_eq!(g * a + g * b, g * (a + b));
        prop_assert_eq!(g * a - g * b, g * (a - b));
        prop_assert_eq!((g * a).double(), g * (a + a));
        prop_assert_eq!(-(g * a), g * (-a));
        prop_assert_eq!(
            EdwardsSubgroupPoint::decompress(&(g * a).compress()).unwrap(),
            g * a
        );

        // On a point of order two the product of the scalars is reduced modulo l first.
        let torsion = low_order(ORDER_2);
        let two = small(2);
        let half = two.invert().unwrap();
        prop_assert_eq!((torsion * two) * half, EdwardsPoint::IDENTITY);
        prop_assert_eq!(torsion * (two * half), torsion);
    }
}
