//! Decaf448 and its scalars through the public interface.

#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(clippy::op_ref, reason = "the operators on references are under test")]

#[path = "../src/elligator/tests/vectors.rs"]
mod uniform;
#[path = "../src/point/tests/vectors.rs"]
mod vectors;

use cx448::{
    DecafPoint,
    decaf::{CompressedDecaf, DecafScalar},
    edwards::EdwardsScalar,
};
use num_bigint::BigUint;
use proptest::prelude::*;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

fn order() -> BigUint {
    (BigUint::from(1u8) << 446u32)
        - "13818066809895115352007386748515426880336692474882178609894547503885"
            .parse::<BigUint>()
            .unwrap()
}

fn value(s: &DecafScalar) -> BigUint {
    BigUint::from_bytes_le(&s.to_bytes())
}

fn scalar() -> impl Strategy<Value = DecafScalar> {
    prop_oneof![
        8 => prop::collection::vec(any::<u8>(), 112)
            .prop_map(|v| DecafScalar::from_bytes_mod_order_slice(&v)),
        1 => (0u64..40).prop_map(DecafScalar::from),
        1 => (0u64..40).prop_map(|w| -DecafScalar::from(w)),
    ]
}

fn point() -> impl Strategy<Value = DecafPoint> {
    scalar().prop_map(|s| DecafPoint::mul_by_generator(&s))
}

#[test]
fn the_debug_output_of_a_scalar_does_not_depend_on_its_value() {
    assert_eq!(
        format!("{:?}", DecafScalar::ONE),
        format!("{:?}", DecafScalar::ZERO)
    );
    assert_eq!(
        format!("{:?}", EdwardsScalar::ONE),
        format!("{:?}", EdwardsScalar::ZERO)
    );
}

#[test]
fn multiples_of_the_generator_match_rfc_9496() {
    let mut sum = DecafPoint::IDENTITY;
    for (k, expected) in (0u64..).zip(vectors::MULTIPLES) {
        let scalar = DecafScalar::from(k);
        assert_eq!(sum.compress().0, expected);
        assert_eq!((DecafPoint::GENERATOR * scalar).compress().0, expected);
        assert_eq!((scalar * DecafPoint::GENERATOR).compress().0, expected);
        assert_eq!(DecafPoint::mul_by_generator(&scalar).compress().0, expected);
        assert_eq!(CompressedDecaf(expected).decompress().unwrap(), sum);
        assert_eq!(DecafPoint::try_from(&expected), Ok(sum));
        sum += DecafPoint::GENERATOR;
    }
    assert!(bool::from(DecafPoint::IDENTITY.is_identity()));
    assert!(!bool::from(DecafPoint::GENERATOR.is_identity()));
    assert_eq!(DecafPoint::default(), DecafPoint::IDENTITY);
    assert_eq!(CompressedDecaf::default(), DecafPoint::IDENTITY.compress());
}

#[test]
fn invalid_encodings_of_rfc_9496_do_not_decompress() {
    for encoding in vectors::INVALID {
        assert!(bool::from(CompressedDecaf(encoding).decompress().is_none()));
        assert!(DecafPoint::try_from(&encoding).is_err());
        assert!(DecafPoint::try_from(&encoding[..]).is_err());
    }
    assert!(DecafPoint::try_from(&vectors::MULTIPLES[1][..55]).is_err());
    assert!(CompressedDecaf::try_from(&vectors::MULTIPLES[1][..55]).is_err());
}

#[test]
fn the_encoding_of_the_modulus_does_not_decompress() {
    let mut modulus = [0xff; 56];
    modulus[28] = 0xfe;
    assert!(bool::from(CompressedDecaf(modulus).decompress().is_none()));
    assert!(DecafPoint::try_from(&modulus).is_err());
}

#[test]
fn from_uniform_bytes_matches_rfc_9496() {
    for (input, expected) in uniform::FROM_UNIFORM_BYTES {
        assert_eq!(
            DecafPoint::from_uniform_bytes(&input).compress().0,
            expected
        );
    }
}

#[test]
fn scalars_decode_only_canonical_bytes() {
    let mut order_bytes = [0; 56];
    order_bytes.copy_from_slice(&order().to_bytes_le());
    assert!(bool::from(
        DecafScalar::from_canonical_bytes(&order_bytes).is_none()
    ));
    assert_eq!(
        DecafScalar::from_bytes_mod_order(&order_bytes),
        DecafScalar::ZERO
    );
    let mut below = order_bytes;
    below[0] -= 1;
    assert_eq!(
        DecafScalar::from_canonical_bytes(&below).unwrap(),
        -DecafScalar::ONE
    );

    let mut wide = [0; 57];
    wide[..56].copy_from_slice(&below);
    assert_eq!(
        EdwardsScalar::from_canonical_bytes(&wide).unwrap(),
        -EdwardsScalar::ONE
    );
    assert_eq!((-EdwardsScalar::ONE).to_bytes_rfc_8032(), wide);
    wide[56] = 1;
    assert!(bool::from(
        EdwardsScalar::from_canonical_bytes(&wide).is_none()
    ));
    assert_eq!(
        EdwardsScalar::from_bytes_mod_order(&wide),
        EdwardsScalar::from_bytes_mod_order_slice(&wide)
    );
    assert_eq!(
        EdwardsScalar::from(DecafScalar::from(7u8)),
        EdwardsScalar::from(7u16)
    );
    assert_eq!(
        DecafScalar::from(EdwardsScalar::from(7u32)),
        DecafScalar::from(7u64)
    );
}

#[test]
fn zero_has_no_inverse() {
    assert!(bool::from(DecafScalar::ZERO.invert().is_none()));
    assert!(bool::from(DecafScalar::ZERO.is_zero()));
    assert!(!bool::from(DecafScalar::ONE.is_zero()));
    assert_eq!(DecafScalar::default(), DecafScalar::ZERO);
}

#[cfg(feature = "rand_core")]
#[test]
fn random_values_differ() {
    use chacha20::{ChaCha8Rng, rand_core::SeedableRng};

    let mut rng = ChaCha8Rng::from_seed([3; 32]);
    assert_ne!(DecafScalar::random(&mut rng), DecafScalar::random(&mut rng));
    assert_ne!(DecafPoint::random(&mut rng), DecafPoint::random(&mut rng));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn scalar_operators_match_the_integers(a in scalar(), b in scalar()) {
        let (x, y) = (value(&a), value(&b));
        prop_assert_eq!(value(&(a + b)), (&x + &y) % order());
        prop_assert_eq!(value(&(&a - &b)), (&x + order() - &y) % order());
        prop_assert_eq!(value(&(a * &b)), (&x * &y) % order());
        prop_assert_eq!(value(&-a), (order() - &x) % order());
        prop_assert_eq!(value(&a.double()), (&x + &x) % order());
        prop_assert_eq!(value(&a.square()), (&x * &x) % order());
        prop_assert_eq!(a.div_by_2().double(), a);
        let mut c = a;
        c += b;
        c -= &a;
        c *= a;
        prop_assert_eq!(c, a * b);
        prop_assert_eq!([a, b].iter().sum::<DecafScalar>(), a + b);
        prop_assert_eq!([a, b].into_iter().product::<DecafScalar>(), a * b);
        if let Some(inverse) = Option::<DecafScalar>::from(a.invert()) {
            prop_assert_eq!(a * inverse, DecafScalar::ONE);
        }
        let selected = DecafScalar::conditional_select(&a, &b, Choice::from(1));
        prop_assert_eq!(selected, b);
        prop_assert_eq!(bool::from(a.ct_eq(&b)), x == y);
        prop_assert_eq!(DecafScalar::from_canonical_bytes(&a.to_bytes()).unwrap(), a);
        prop_assert_eq!(DecafScalar::from_bytes_mod_order_wide(&[0xff; 112]), DecafScalar::from_bytes_mod_order_slice(&[0xff; 112]));
    }

    #[test]
    fn point_operators_follow_the_group_law(a in scalar(), b in scalar(), p in point()) {
        let (pa, pb) = (DecafPoint::mul_by_generator(&a), DecafPoint::mul_by_generator(&b));
        prop_assert_eq!(pa + pb, DecafPoint::mul_by_generator(&(a + b)));
        prop_assert_eq!(&pa - &pb, DecafPoint::mul_by_generator(&(a - b)));
        prop_assert_eq!(-pa, DecafPoint::mul_by_generator(&-a));
        prop_assert_eq!(pa.double(), pa + pa);
        prop_assert_eq!(pa * b, DecafPoint::mul_by_generator(&(a * b)));
        prop_assert_eq!(a * p + b * p, (a + b) * p);
        prop_assert_eq!([pa, pb, p].iter().sum::<DecafPoint>(), pa + pb + p);
        let mut q = p;
        q += pa;
        q -= &pa;
        q *= a;
        prop_assert_eq!(q, p * a);
        prop_assert_eq!(
            DecafPoint::vartime_double_scalar_mul_generator(&a, &p, &b),
            pa + p * b
        );
        prop_assert_eq!(p.compress().decompress().unwrap(), p);
        prop_assert_eq!(<[u8; 56]>::from(p), p.compress().to_bytes());
        prop_assert_eq!(DecafPoint::conditional_select(&p, &pa, Choice::from(0)), p);
        prop_assert_eq!(p == pa, p.compress() == pa.compress());
    }
}
