mod vectors;

use proptest::prelude::*;
use subtle::Choice;

use super::{Niels, Point, TWISTED_D};
use crate::{
    field::FieldElement,
    scalar::{SCALAR_SER_BYTES, Scalar},
};

fn scalar() -> impl Strategy<Value = Scalar> {
    prop_oneof![
        8 => prop::collection::vec(any::<u8>(), SCALAR_SER_BYTES).prop_map(|v| Scalar::decode_long(&v)),
        1 => (0u64..40).prop_map(Scalar::set_unsigned),
        1 => (0u64..40).prop_map(|w| Scalar::ZERO.sub(&Scalar::set_unsigned(w))),
    ]
}

fn point() -> impl Strategy<Value = Point> {
    scalar().prop_map(|s| Point::BASE.point_scalarmul(&s))
}

/// Returns `p` as `((y - x) / 2, (y + x) / 2, d * x * y)`, for `p` with `z = 1`.
fn halved_niels(p: &Point) -> Niels {
    let half = FieldElement::ONE.add(&FieldElement::ONE).invert();
    Niels {
        a: p.y.sub(&p.x).mul(&half),
        b: p.y.add(&p.x).mul(&half),
        c: p.t.mulw(TWISTED_D),
    }
}

/// Returns `p` with `z = 1`.
fn affine(p: &Point) -> Point {
    let (affine, _) = Point::point_decode(&p.point_encode(), Choice::from(1));
    affine
}

fn allow_identity() -> Choice {
    Choice::from(1)
}

#[test]
fn base_is_the_decoding_of_the_generator() {
    let (base, is_valid) = Point::point_decode(&vectors::MULTIPLES[1], Choice::from(0));
    assert!(bool::from(is_valid));
    assert!(bool::from(Point::BASE.point_valid()));
    assert!(bool::from(base.point_eq(&Point::BASE)));
    assert_eq!(Point::BASE.point_encode(), vectors::MULTIPLES[1]);
}

#[test]
fn additions_give_the_multiples_of_the_generator() {
    let mut multiple = Point::IDENTITY;
    for expected in vectors::MULTIPLES {
        assert!(bool::from(multiple.point_valid()));
        assert_eq!(multiple.point_encode(), expected);
        multiple = multiple.point_add(&Point::BASE);
    }
}

#[test]
fn scalarmul_gives_the_multiples_of_the_generator() {
    for (k, expected) in (0u64..).zip(vectors::MULTIPLES) {
        let multiple = Point::BASE.point_scalarmul(&Scalar::set_unsigned(k));
        assert!(bool::from(multiple.point_valid()));
        assert_eq!(multiple.point_encode(), expected);
    }
}

#[test]
fn decode_accepts_the_multiples_of_the_generator() {
    for encoding in vectors::MULTIPLES {
        let (multiple, is_valid) = Point::point_decode(&encoding, allow_identity());
        assert!(bool::from(is_valid));
        assert!(bool::from(multiple.point_valid()));
        assert_eq!(multiple.point_encode(), encoding);
    }
}

#[test]
fn decode_rejects_the_invalid_encodings() {
    for encoding in vectors::INVALID {
        let (_, is_valid) = Point::point_decode(&encoding, allow_identity());
        assert!(!bool::from(is_valid));
    }
}

#[test]
fn decode_rejects_the_identity_on_request() {
    let (_, is_valid) = Point::point_decode(&vectors::MULTIPLES[0], Choice::from(0));
    assert!(!bool::from(is_valid));
    let (identity, is_valid) = Point::point_decode(&vectors::MULTIPLES[0], allow_identity());
    assert!(bool::from(is_valid));
    assert!(bool::from(identity.point_eq(&Point::IDENTITY)));
}

#[test]
fn valid_rejects_coordinates_off_the_curve() {
    let zero = FieldElement::ZERO;
    let all_zero = Point {
        x: zero,
        y: zero,
        z: zero,
        t: zero,
    };
    assert!(!bool::from(all_zero.point_valid()));
    let wrong_t = Point {
        t: FieldElement::ONE,
        ..Point::BASE
    };
    assert!(!bool::from(wrong_t.point_valid()));
    let off_curve = Point {
        y: FieldElement::ONE,
        t: Point::BASE.x,
        ..Point::BASE
    };
    assert!(!bool::from(off_curve.point_valid()));
}

#[test]
fn the_group_order_times_the_generator_is_the_identity() {
    let order_minus_one = Scalar::ZERO.sub(&Scalar::ONE);
    let last = Point::BASE.point_scalarmul(&order_minus_one);
    assert!(bool::from(last.point_eq(&Point::BASE.point_negate())));
    assert!(bool::from(
        last.point_add(&Point::BASE).point_eq(&Point::IDENTITY)
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn encode_and_decode_round_trip(p in point()) {
        let (decoded, is_valid) = Point::point_decode(&p.point_encode(), allow_identity());
        prop_assert!(bool::from(is_valid));
        prop_assert!(bool::from(decoded.point_eq(&p)));
        prop_assert_eq!(decoded.point_encode(), p.point_encode());
    }

    #[test]
    fn scalarmul_is_linear_in_the_scalar(a in scalar(), b in scalar()) {
        let sum = Point::BASE.point_scalarmul(&a.add(&b));
        let pa = Point::BASE.point_scalarmul(&a);
        let pb = Point::BASE.point_scalarmul(&b);
        prop_assert!(bool::from(pa.point_valid()));
        prop_assert!(bool::from(sum.point_eq(&pa.point_add(&pb))));
        let difference = Point::BASE.point_scalarmul(&a.sub(&b));
        prop_assert!(bool::from(difference.point_eq(&pa.point_sub(&pb))));
    }

    #[test]
    fn scalarmul_composes(a in scalar(), b in scalar()) {
        let product = Point::BASE.point_scalarmul(&a.mul(&b));
        let nested = Point::BASE.point_scalarmul(&a).point_scalarmul(&b);
        prop_assert!(bool::from(nested.point_valid()));
        prop_assert_eq!(nested.point_encode(), product.point_encode());
    }

    #[test]
    fn double_is_an_addition_to_itself(p in point()) {
        let double = p.point_double();
        prop_assert!(bool::from(double.point_valid()));
        prop_assert!(bool::from(double.point_eq(&p.point_add(&p))));
        prop_assert_eq!(double.point_encode(), p.point_add(&p).point_encode());
    }

    #[test]
    fn negate_gives_the_inverse(p in point(), q in point()) {
        let negated = p.point_negate();
        prop_assert!(bool::from(negated.point_valid()));
        prop_assert!(bool::from(p.point_add(&negated).point_eq(&Point::IDENTITY)));
        prop_assert!(bool::from(q.point_sub(&p).point_eq(&q.point_add(&negated))));
    }

    #[test]
    fn niels_forms_add_and_subtract_their_point(p in point(), q in point()) {
        let p = affine(&p);
        let niels = halved_niels(&p);
        prop_assert_eq!(Point::niels_to_pt(&niels).point_encode(), p.point_encode());

        let (mut sum, mut difference) = (q, q);
        sum.add_niels_to_pt(&niels, false);
        difference.sub_niels_from_pt(&niels, false);
        prop_assert!(bool::from(sum.point_valid() & difference.point_valid()));
        prop_assert_eq!(sum.point_encode(), q.point_add(&p).point_encode());
        prop_assert_eq!(difference.point_encode(), q.point_sub(&p).point_encode());

        let negated = niels.cond_neg_niels(Choice::from(1));
        let mut sum = q;
        sum.add_niels_to_pt(&negated, false);
        prop_assert_eq!(sum.point_encode(), q.point_sub(&p).point_encode());

        let pniels = p.pt_to_pniels();
        prop_assert_eq!(Point::pniels_to_pt(&pniels).point_encode(), p.point_encode());
        let (mut sum, mut difference) = (q, q);
        sum.add_pniels_to_pt(&pniels, false);
        difference.sub_pniels_from_pt(&pniels, false);
        prop_assert!(bool::from(sum.point_valid() & difference.point_valid()));
        prop_assert_eq!(sum.point_encode(), q.point_add(&p).point_encode());
        prop_assert_eq!(difference.point_encode(), q.point_sub(&p).point_encode());
    }

    #[test]
    fn eq_separates_distinct_elements(a in scalar(), b in scalar()) {
        let pa = Point::BASE.point_scalarmul(&a);
        let pb = Point::BASE.point_scalarmul(&b);
        prop_assert_eq!(bool::from(pa.point_eq(&pb)), bool::from(a.eq(&b)));
    }
}
