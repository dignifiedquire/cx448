extern crate alloc;

use alloc::{vec, vec::Vec};
use core::mem;

use num_bigint::{BigInt, Sign};
use proptest::prelude::*;

use super::{
    COORDINATE_WORDS, SCALAR_WORDS, ShortInteger, TARGET_BITS, shift_and_add, bit_length, mul,
    MAX_STEPS, split_non_secret, split_within, to_words,
};
use crate::scalar::{SC_P, SCALAR_SER_BYTES, Scalar};

fn order() -> BigInt {
    BigInt::from_bytes_le(Sign::Plus, &SC_P.encode())
}

fn value(x: &ShortInteger) -> BigInt {
    let abs = BigInt::from_bytes_le(Sign::Plus, &x.abs.encode());
    if x.is_negative { -abs } else { abs }
}

fn scalar(n: &BigInt) -> Scalar {
    let mut bytes = [0; SCALAR_SER_BYTES];
    let (_, digits) = n.to_bytes_le();
    bytes[..digits.len()].copy_from_slice(&digits);
    Scalar::decode(&bytes).unwrap()
}

fn to_signed(words: &[u64]) -> BigInt {
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    BigInt::from_signed_bytes_le(&bytes)
}

fn len(x: &BigInt) -> u64 {
    if x.sign() == Sign::Minus {
        (-x - BigInt::from(1)).bits()
    } else {
        x.bits()
    }
}

fn algorithm_4(k: &BigInt) -> (BigInt, BigInt) {
    let n = order();
    let (mut norm_u, mut norm_v, mut p) = (&n * &n, k * k + 1, &n * k);
    let (mut u, mut v) = ((n.clone(), BigInt::from(0)), (k.clone(), BigInt::from(1)));
    let t = len(&n) + 1;
    loop {
        if norm_u < norm_v {
            mem::swap(&mut u, &mut v);
            mem::swap(&mut norm_u, &mut norm_v);
        }
        if len(&norm_v) <= t {
            return v;
        }
        let s = len(&p).saturating_sub(len(&norm_v));
        if p > BigInt::from(0) {
            u = (u.0 - (&v.0 << s), u.1 - (&v.1 << s));
            norm_u = norm_u + (&norm_v << (2 * s)) - (&p << (s + 1));
            p -= &norm_v << s;
        } else {
            u = (u.0 + (&v.0 << s), u.1 + (&v.1 << s));
            norm_u = norm_u + (&norm_v << (2 * s)) + (&p << (s + 1));
            p += &norm_v << s;
        }
    }
}

fn assert_split(k: &BigInt) {
    let (c0, c1) = split_non_secret(&scalar(k)).unwrap();
    let (c0, c1) = (value(&c0), value(&c1));
    let zero = BigInt::from(0);
    assert_eq!((&c0 - &c1 * k) % order(), zero, "{k}");
    assert_ne!(c1, zero, "{k}");
    assert!(&c0 * &c0 + &c1 * &c1 < BigInt::from(1) << 447u32, "{k}");
    assert_eq!((c0, c1), algorithm_4(k), "{k}");
}

#[test]
fn split_gives_a_short_fraction_at_the_edges() {
    let (one, l) = (BigInt::from(1), order());
    let root = l.sqrt();
    let mut cases = vec![
        BigInt::from(0),
        one.clone(),
        BigInt::from(2),
        BigInt::from(3),
        &l - 1,
        &l - 2,
        &l - 3,
        (&l - 1) / 2,
        (&l + 1) / 2,
        (&l + 1) / 3,
        root.clone(),
        &root - 1,
        &root + 1,
        &l - &root,
        (&l / &root) * &root,
    ];
    for bits in [64u32, 128, 192, 222, 223, 224, 225, 256, 320, 384, 445] {
        let power = &one << bits;
        cases.extend([&power - 1, power.clone(), &power + 1, &l - &power]);
    }
    for k in &cases {
        assert_split(k);
    }
}

#[test]
fn split_of_zero_and_of_one_is_the_second_basis_vector() {
    for k in [0u8, 1] {
        let (c0, c1) = split_non_secret(&scalar(&BigInt::from(k))).unwrap();
        assert_eq!((value(&c0), value(&c1)), (BigInt::from(k), BigInt::from(1)));
    }
}

#[test]
fn split_gives_up_after_the_allowed_steps() {
    let k = scalar(&BigInt::from_bytes_le(Sign::Plus, &[0xa7; 55]));
    assert!(split_within(&k, 3).is_none());
    assert!(split_within(&k, MAX_STEPS).is_some());
    assert_eq!(MAX_STEPS, 1785);
}

#[test]
fn split_of_minus_one_has_a_negative_part() {
    let (c0, c1) = split_non_secret(&Scalar::ZERO.sub(&Scalar::ONE)).unwrap();
    assert_ne!(c0.is_negative, c1.is_negative);
    assert_eq!(value(&c0).magnitude(), value(&c1).magnitude());
}

#[test]
fn the_target_is_one_bit_more_than_the_order() {
    assert_eq!(u64::from(TARGET_BITS), order().bits() + 1);
}

#[test]
fn bit_length_is_the_len_of_the_paper_at_the_edges() {
    let cases: [([u64; 2], u32); 8] = [
        ([0, 0], 0),
        ([1, 0], 1),
        ([u64::MAX, 0], 64),
        ([0, 1], 65),
        ([u64::MAX, u64::MAX >> 1], 127),
        ([u64::MAX, u64::MAX], 0),
        ([0, u64::MAX], 64),
        ([0, 1 << 63], 127),
    ];
    for (words, expected) in cases {
        assert_eq!(bit_length(&words), expected, "{words:x?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn split_gives_a_short_fraction(bytes in any::<[u8; SCALAR_SER_BYTES]>()) {
        let k = BigInt::from_bytes_le(Sign::Plus, &bytes) % order();
        assert_split(&k);
    }

    #[test]
    fn split_gives_a_short_fraction_of_a_short_scalar(
        bytes in any::<[u8; SCALAR_SER_BYTES]>(),
        bits in 1u32..446,
        is_negated in any::<bool>(),
    ) {
        let k = BigInt::from_bytes_le(Sign::Plus, &bytes) % (BigInt::from(1) << bits);
        let k = if is_negated { (order() - k) % order() } else { k };
        assert_split(&k);
    }

    #[test]
    fn mul_gives_the_product(a in any::<[u8; SCALAR_SER_BYTES]>(), b in any::<[u8; SCALAR_SER_BYTES]>()) {
        let (x, y) = (Scalar::decode_reduce(&a), Scalar::decode_reduce(&b));
        let product = mul(&to_words(&x), &to_words(&y));
        let expected = BigInt::from_bytes_le(Sign::Plus, &x.encode()) * BigInt::from_bytes_le(Sign::Plus, &y.encode());
        prop_assert_eq!(product.len(), 2 * SCALAR_WORDS);
        prop_assert_eq!(to_signed(&product), expected);
    }

    #[test]
    fn bit_length_is_the_len_of_the_paper(words in any::<[u64; COORDINATE_WORDS]>(), drop in 0u32..256) {
        let x: BigInt = to_signed(&words) >> drop;
        let bytes = (&x + (BigInt::from(1) << 256u32)).to_bytes_le().1;
        let mut shifted = [0u64; COORDINATE_WORDS];
        for (word, chunk) in shifted.iter_mut().zip(bytes.chunks(8)) {
            let mut le = [0; 8];
            le[..chunk.len()].copy_from_slice(chunk);
            *word = u64::from_le_bytes(le);
        }
        prop_assert_eq!(to_signed(&shifted), x.clone());
        prop_assert_eq!(u64::from(bit_length(&shifted)), len(&x));
    }

    #[test]
    fn shift_and_add_adds_or_subtracts_modulo_the_length(
        acc in any::<[u64; COORDINATE_WORDS]>(),
        rhs in any::<[u64; COORDINATE_WORDS]>(),
        shift in 0u32..300,
        is_negated in any::<bool>(),
    ) {
        let modulus = BigInt::from(1) << 256u32;
        let term = to_signed(&rhs) << shift;
        let expected = if is_negated { to_signed(&acc) - term } else { to_signed(&acc) + term };
        let mut sum = acc;
        shift_and_add(&mut sum, &rhs, shift, is_negated);
        prop_assert_eq!((to_signed(&sum) - expected) % modulus, BigInt::from(0));
    }
}
