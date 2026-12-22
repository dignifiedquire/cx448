extern crate alloc;

use alloc::vec;
use core::array;

use num_bigint::BigUint;
use proptest::prelude::*;

use super::{INVERSE_OF_STEPS, OUTER, INNER, invert, lzcnt};
use crate::field::FieldElement;

fn element(bytes: &[u8; 56]) -> FieldElement {
    FieldElement::deserialize_reduce(bytes)
}

fn bytes_of(value: impl Fn(usize) -> u8) -> [u8; 56] {
    array::from_fn(value)
}

#[test]
fn invert_matches_the_fermat_chain_at_the_edges() {
    let p_minus = |k: u8| bytes_of(|i| if i == 0 { 0xff - k } else if i == 28 { 0xfe } else { 0xff });
    let cases = [
        [0; 56],
        bytes_of(|i| u8::from(i == 0)),
        bytes_of(|i| 2 * u8::from(i == 0)),
        bytes_of(|i| 3 * u8::from(i == 0)),
        bytes_of(|i| u8::from(i == 28)),
        bytes_of(|i| 0x80 * u8::from(i == 55)),
        bytes_of(|i| u8::from(i == 0) + 0x80 * u8::from(i == 55)),
        bytes_of(|i| if i < 28 { 0xff } else { 0 }),
        bytes_of(|i| if i < 28 { 0 } else { 0xff }),
        bytes_of(|i| 0x55 + 0x55 * u8::from(i % 2 == 0)),
        p_minus(0),
        p_minus(1),
        p_minus(2),
        [0xff; 56],
    ];
    for bytes in cases {
        let x = element(&bytes);
        assert_eq!(invert(&x).serialize(), x.invert_fermat().serialize(), "{bytes:02x?}");
    }
}

#[test]
fn invert_matches_the_fermat_chain_and_the_integers_on_structured_inputs() {
    let one = BigUint::from(1u8);
    let p = (&one << 448u32) - (&one << 224u32) - &one;
    let mut cases = vec![
        &p - 1u8,
        &p - 2u8,
        (&p - 1u8) >> 1u32,
        (&p + 1u8) >> 1u32,
        p.sqrt(),
    ];
    for bit in 0u32..448 {
        let power = &one << bit;
        cases.extend([
            power.clone(),
            &power - 1u8,
            &power + 1u8,
            &p - &power,
            (&p + &power) / 3u8,
        ]);
    }
    let (mut previous, mut fibonacci) = (one.clone(), one.clone());
    while fibonacci < p {
        (previous, fibonacci) = (fibonacci.clone(), &previous + &fibonacci);
        cases.push(previous.clone());
    }
    for x in &cases {
        let x = x % &p;
        let mut bytes = [0; 56];
        let digits = x.to_bytes_le();
        bytes[..digits.len()].copy_from_slice(&digits);
        let x_element = element(&bytes);
        let inverse = invert(&x_element);
        assert_eq!(
            inverse.serialize(),
            x_element.invert_fermat().serialize(),
            "{x:x}"
        );
        let product = (&x * BigUint::from_bytes_le(&inverse.serialize())) % &p;
        assert_eq!(product, BigUint::from(u8::from(x != BigUint::ZERO)), "{x:x}");
    }
}

#[test]
fn invert_matches_the_fermat_chain_on_sums_that_are_not_reduced() {
    let modulus = bytes_of(|i| if i == 28 { 0xfe } else { 0xff });
    for bytes in [modulus, [0xff; 56], bytes_of(|i| 0x55 + 0x55 * u8::from(i % 2 == 0))] {
        let x = element(&bytes);
        let sum = x.add_nr(&x).add_nr(&x);
        let expected = x.add(&x).add(&x).invert_fermat();
        assert_eq!(invert(&sum).serialize(), expected.serialize(), "{bytes:02x?}");
    }
}

#[test]
fn invert_of_zero_is_zero() {
    assert_eq!(invert(&FieldElement::ZERO).serialize(), [0; 56]);
    assert_eq!(invert(&element(&[0xff; 56]).sub(&element(&[0xff; 56]))).serialize(), [0; 56]);
}

#[test]
fn the_constant_undoes_one_doubling_per_inner_step() {
    let steps = OUTER * INNER as usize;
    assert_eq!(steps, 899);
    let mut x = INVERSE_OF_STEPS;
    for _ in 0..steps {
        x = x.add(&x);
    }
    assert_eq!(x.serialize(), FieldElement::ONE.serialize());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn invert_matches_the_fermat_chain(bytes in any::<[u8; 56]>()) {
        let x = element(&bytes);
        prop_assert_eq!(invert(&x).serialize(), x.invert_fermat().serialize());
    }

    #[test]
    fn invert_gives_the_multiplicative_inverse_of_a_sum(a in any::<[u8; 56]>(), b in any::<[u8; 56]>()) {
        let x = element(&a).add(&element(&b));
        let expected = if bool::from(x.eq(&FieldElement::ZERO)) { FieldElement::ZERO } else { FieldElement::ONE };
        prop_assert_eq!(x.mul(&invert(&x)).serialize(), expected.serialize());
    }

    #[test]
    fn invert_handles_short_values(bytes in any::<[u8; 56]>(), keep in 1usize..56) {
        let short = bytes_of(|i| if i < keep { bytes[i] } else { 0 });
        let x = element(&short);
        prop_assert_eq!(invert(&x).serialize(), x.invert_fermat().serialize());
    }

    #[test]
    fn lzcnt_counts_the_leading_zeros(x in any::<u64>(), shift in 0u32..64) {
        prop_assert_eq!(lzcnt(x >> shift), u64::from((x >> shift).leading_zeros()));
    }
}

#[test]
fn lzcnt_of_zero_is_64() {
    assert_eq!(lzcnt(0), 64);
}
