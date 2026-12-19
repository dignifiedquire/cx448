use num_bigint::BigUint;
use proptest::prelude::*;
use subtle::Choice;

use super::{SC_P, SC_R2, SCALAR_SER_BYTES, Scalar};

fn order() -> BigUint {
    (BigUint::from(1u8) << 446u32)
        - "13818066809895115352007386748515426880336692474882178609894547503885"
            .parse::<BigUint>()
            .unwrap()
}

fn value(s: &Scalar) -> BigUint {
    BigUint::from_bytes_le(&s.encode())
}

fn bytes() -> impl Strategy<Value = [u8; SCALAR_SER_BYTES]> {
    let near_order = |delta: u8, above: bool| {
        let n = if above {
            order() + delta
        } else {
            order() - delta
        };
        let mut out = [0; SCALAR_SER_BYTES];
        out.copy_from_slice(&n.to_bytes_le());
        Just(out)
    };
    prop_oneof![
        6 => prop::collection::vec(any::<u8>(), SCALAR_SER_BYTES).prop_map(|v| {
            let mut out = [0; SCALAR_SER_BYTES];
            out.copy_from_slice(&v);
            out
        }),
        1 => Just([0; SCALAR_SER_BYTES]),
        1 => Just([0xff; SCALAR_SER_BYTES]),
        1 => near_order(0, false),
        1 => near_order(1, false),
        1 => near_order(1, true),
    ]
}

fn scalar() -> impl Strategy<Value = Scalar> {
    bytes().prop_map(|bytes| Scalar::decode_reduce(&bytes))
}

#[test]
fn constants_match_the_order() {
    assert_eq!(value(&SC_P), order());
    assert_eq!(value(&SC_R2), (BigUint::from(1u8) << 896u32) % order());
}

#[test]
fn sc_subx_keeps_a_difference_that_the_extra_word_makes_positive() {
    let difference = Scalar::sc_subx(&Scalar::ZERO.0, &Scalar::ONE, &SC_P, 1);
    assert_eq!(difference.encode(), [0xff; SCALAR_SER_BYTES]);
    let difference = Scalar::sc_subx(&Scalar::ZERO.0, &Scalar::ONE, &SC_P, 0);
    assert_eq!(value(&difference), order() - 1u8);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn decode_reduces_and_reports_canonical_bytes(bytes in bytes()) {
        let n = BigUint::from_bytes_le(&bytes);
        prop_assert_eq!(value(&Scalar::decode_reduce(&bytes)), &n % order());
        let canonical: Option<Scalar> = Scalar::decode(&bytes).into();
        prop_assert_eq!(canonical.is_some(), n < order());
        if let Some(s) = canonical {
            prop_assert_eq!(value(&s), n);
        }
    }

    #[test]
    fn decode_long_reduces_any_length(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        let expected = BigUint::from_bytes_le(&bytes) % order();
        prop_assert_eq!(value(&Scalar::decode_long(&bytes)), expected);
    }

    #[test]
    fn decode_long_reduces_bytes_of_all_ones(len in 0usize..200) {
        let bytes = [0xff; 200];
        let bytes = &bytes[..len];
        let expected = BigUint::from_bytes_le(bytes) % order();
        prop_assert_eq!(value(&Scalar::decode_long(bytes)), expected);
    }

    #[test]
    fn add_sub_and_mul_match_the_integers(a in scalar(), b in scalar()) {
        let (x, y) = (value(&a), value(&b));
        prop_assert_eq!(value(&a.add(&b)), (&x + &y) % order());
        prop_assert_eq!(value(&a.sub(&b)), (&x + order() - &y) % order());
        prop_assert_eq!(value(&a.mul(&b)), (&x * &y) % order());
    }

    #[test]
    fn halve_undoes_a_doubling(a in scalar()) {
        let half = a.halve();
        prop_assert!(value(&half) < order());
        prop_assert_eq!(value(&half.add(&half)), value(&a));
    }

    #[test]
    fn eq_and_cond_sel_follow_the_limbs(a in scalar(), b in scalar(), bit in any::<bool>()) {
        prop_assert_eq!(bool::from(a.eq(&b)), a.0 == b.0);
        prop_assert!(bool::from(a.eq(&a)));
        let selected = Scalar::cond_sel(&a, &b, Choice::from(u8::from(bit)));
        prop_assert_eq!(selected.0, if bit { b.0 } else { a.0 });
    }

    #[test]
    fn set_unsigned_holds_the_word(w in any::<u64>()) {
        prop_assert_eq!(value(&Scalar::set_unsigned(w)), BigUint::from(w));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn invert_gives_the_multiplicative_inverse(a in scalar()) {
        let inverse: Option<Scalar> = a.invert().into();
        prop_assert_eq!(inverse.is_none(), bool::from(a.eq(&Scalar::ZERO)));
        if let Some(inverse) = inverse {
            prop_assert_eq!(a.mul(&inverse).encode(), Scalar::ONE.encode());
        }
    }
}
