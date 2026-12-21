//! The points through the traits of the `group` crate.

#![cfg(feature = "group")]
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(clippy::op_ref, reason = "the operators on references are under test")]
#![allow(
    clippy::eq_op,
    reason = "the group laws compare an expression with itself"
)]

use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
use cx448::{
    ByteRepr, DecafPoint, EdwardsPoint,
    edwards::{CompressedEdwardsY, EdwardsSubgroupPoint},
    ff::Field,
    group::{Group, GroupEncoding},
};
use hex_literal::hex;

// The points of low order, `ED448_TORSION_SUBGROUP` of noble-curves.
const ORDER_2: [u8; 57] = hex!(
    "feffffffffffffffffffffffffffffffffffffffffffffffffffffff
     feffffffffffffffffffffffffffffffffffffffffffffffffffffff00"
);
const ORDER_4: [u8; 57] = [0; 57];

fn the_group_laws_hold<G: Group + GroupEncoding>() {
    let mut rng = ChaCha8Rng::from_seed([11; 32]);
    let g = G::generator();
    assert!(bool::from(G::identity().is_identity()));
    assert!(!bool::from(g.is_identity()));
    assert_eq!(
        G::from_bytes(&G::identity().to_bytes()).unwrap(),
        G::identity()
    );

    for _ in 0..16 {
        let (p, q) = (G::random(&mut rng), G::random(&mut rng));
        let (a, b) = (G::Scalar::random(&mut rng), G::Scalar::random(&mut rng));
        assert!(!bool::from(p.is_identity()));
        assert_ne!(p, q);

        assert_eq!(p + q, q + p);
        assert_eq!(p + &q, p + q);
        assert_eq!(p - q, p + (-q));
        assert_eq!(p - &q, p - q);
        assert_eq!(p + G::identity(), p);
        assert_eq!(p - p, G::identity());
        assert_eq!(p.double(), p + p);
        assert_eq!([p, q].iter().sum::<G>(), p + q);
        assert_eq!([p, q].into_iter().sum::<G>(), p + q);

        assert_eq!(g * (a + b), g * a + g * b);
        assert_eq!(g * (a * b), (g * a) * b);
        assert_eq!(g * &a, g * a);
        assert_eq!(G::mul_by_generator(&a), g * a);
        assert_eq!(p * G::Scalar::ONE, p);
        assert_eq!(p * G::Scalar::ZERO, G::identity());

        let mut assigned = p;
        assigned += q;
        assigned -= &q;
        assigned *= a;
        assigned *= &b;
        assert_eq!(assigned, p * (a * b));

        assert_eq!(G::from_bytes(&p.to_bytes()).unwrap(), p);
        assert_eq!(G::from_bytes_unchecked(&p.to_bytes()).unwrap(), p);
    }
}

#[test]
fn decaf448_is_a_group() {
    the_group_laws_hold::<DecafPoint>();
    assert!(bool::from(
        DecafPoint::from_bytes(&ByteRepr([0xff; 56])).is_none()
    ));
}

#[test]
fn the_subgroup_is_a_group() {
    the_group_laws_hold::<EdwardsSubgroupPoint>();
    assert_eq!(
        EdwardsPoint::from(EdwardsSubgroupPoint::GENERATOR),
        EdwardsPoint::GENERATOR
    );
    assert_eq!(
        EdwardsSubgroupPoint::default(),
        EdwardsSubgroupPoint::IDENTITY
    );
}

#[test]
fn points_outside_the_subgroup_do_not_decode() {
    for bytes in [ORDER_2, ORDER_4] {
        let repr = ByteRepr(bytes);
        assert!(bool::from(
            EdwardsSubgroupPoint::from_bytes(&repr).is_none()
        ));
        assert!(bool::from(
            EdwardsSubgroupPoint::from_bytes_unchecked(&repr).is_none()
        ));
    }
    let generator = ByteRepr(CompressedEdwardsY::GENERATOR.0);
    assert_eq!(
        EdwardsSubgroupPoint::from_bytes(&generator).unwrap(),
        EdwardsSubgroupPoint::GENERATOR
    );
}
