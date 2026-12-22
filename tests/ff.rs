//! The scalars through the traits of the `ff` crate.

#![cfg(feature = "ff")]
#![allow(clippy::unwrap_used, reason = "tests")]

use chacha20::{ChaCha8Rng, rand_core::SeedableRng};
use cx448::{ByteRepr, decaf::DecafScalar, edwards::EdwardsScalar, ff::PrimeField};
use num_bigint::BigUint;

fn order() -> BigUint {
    (BigUint::from(1u8) << 446u32)
        - "13818066809895115352007386748515426880336692474882178609894547503885"
            .parse::<BigUint>()
            .unwrap()
}

fn value<F: PrimeField>(x: &F) -> BigUint {
    BigUint::from_bytes_le(x.to_repr().as_ref())
}

fn element<F: PrimeField>(n: &BigUint) -> F {
    let mut repr = F::Repr::default();
    let bytes = n.to_bytes_le();
    repr.as_mut()[..bytes.len()].copy_from_slice(&bytes);
    F::from_repr(repr).unwrap()
}

fn exponent(n: &BigUint) -> Vec<u64> {
    n.to_u64_digits()
}

fn the_constants_describe_the_field<F: PrimeField>() {
    let l = order();
    let one = BigUint::from(1u8);

    assert_eq!(
        BigUint::parse_bytes(F::MODULUS.trim_start_matches("0x").as_bytes(), 16).unwrap(),
        l
    );
    assert_eq!(u64::from(F::NUM_BITS), l.bits());
    assert_eq!(F::CAPACITY, F::NUM_BITS - 1);
    assert_eq!(F::TWO_INV * F::from(2), F::ONE);

    // l - 1 = 2^S * t with t odd.
    let t = (&l - &one) >> F::S;
    assert_eq!(&t & &one, one);
    assert_eq!((&t << F::S) + &one, l);

    assert_eq!(
        F::ROOT_OF_UNITY,
        F::MULTIPLICATIVE_GENERATOR.pow_vartime(exponent(&t))
    );
    assert_eq!(F::ROOT_OF_UNITY * F::ROOT_OF_UNITY_INV, F::ONE);
    assert_ne!(F::ROOT_OF_UNITY, F::ONE);
    assert_eq!(F::ROOT_OF_UNITY.pow_vartime([1u64 << F::S]), F::ONE);
    assert_eq!(
        F::DELTA,
        F::MULTIPLICATIVE_GENERATOR.pow_vartime([1u64 << F::S])
    );
    assert!(bool::from(F::MULTIPLICATIVE_GENERATOR.sqrt().is_none()));
}

// The prime factors of l - 1, from the primality proofs of SafeCurves.
const ORDER_MINUS_ONE_FACTORS: [(&str, u32); 9] = [
    ("2", 1),
    ("3", 1),
    ("19", 2),
    ("97", 1),
    ("227393", 1),
    ("3009341", 1),
    ("342682509629", 1),
    ("6730519843040614479184435237013", 1),
    (
        "547972593843380542316719287015009101629889568888367769396279985548530313239",
        1,
    ),
];

fn is_probable_prime(n: &BigUint) -> bool {
    let one = BigUint::from(1u8);
    let bases = [2u8, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37].map(BigUint::from);
    if bases.contains(n) {
        return true;
    }
    if *n <= one || bases.iter().any(|base| n % base == BigUint::ZERO) {
        return false;
    }
    let minus_one = n - &one;
    let twos = minus_one.trailing_zeros().unwrap_or(0);
    let odd_part = &minus_one >> twos;
    bases.iter().all(|base| {
        let mut power = base.modpow(&odd_part, n);
        let mut is_witness_of_primality = power == one || power == minus_one;
        for _ in 1..twos {
            power = (&power * &power) % n;
            is_witness_of_primality |= power == minus_one;
        }
        is_witness_of_primality
    })
}

fn the_generator_has_the_full_order<F: PrimeField>() {
    let order_minus_one = order() - BigUint::from(1u8);
    assert!(!is_probable_prime(&(&order_minus_one - 1u8)));
    let mut product = BigUint::from(1u8);
    for (prime, power) in ORDER_MINUS_ONE_FACTORS {
        let prime: BigUint = prime.parse().unwrap();
        assert!(is_probable_prime(&prime), "{prime} is not prime");
        product *= prime.pow(power);
        let cofactor = &order_minus_one / &prime;
        assert_ne!(
            F::MULTIPLICATIVE_GENERATOR.pow_vartime(exponent(&cofactor)),
            F::ONE,
            "the generator has an order that divides (l - 1) / {prime}"
        );
    }
    assert_eq!(product, order_minus_one);
    // 5 is a square, so it cannot generate the group.
    assert_eq!(
        F::from(5).pow_vartime(exponent(&(&order_minus_one >> 1))),
        F::ONE
    );
}

fn the_operations_match_the_integers<F: PrimeField>() {
    let l = order();
    let mut rng = ChaCha8Rng::from_seed([7; 32]);
    for _ in 0..64 {
        let (a, b) = (F::random(&mut rng), F::random(&mut rng));
        let (x, y) = (value(&a), value(&b));
        assert!(x < l);
        assert_ne!(a, b);
        assert_eq!(value(&(a + b)), (&x + &y) % &l);
        assert_eq!(value(&(a * b)), (&x * &y) % &l);
        assert_eq!(value(&(a - b)), (&x + &l - &y) % &l);
        assert_eq!(value(&a.square()), (&x * &x) % &l);
        assert_eq!(value(&a.double()), (&x + &x) % &l);
        assert_eq!(a * a.invert().unwrap(), F::ONE);
        assert_eq!(bool::from(a.is_odd()), x.bit(0));
        assert_eq!(F::from_repr(a.to_repr()).unwrap(), a);

        let root = a.square().sqrt().unwrap();
        assert!(root == a || root == -a);
        // -1 is not a square, so exactly one of a and -a is.
        assert_ne!(
            bool::from(a.sqrt().is_some()),
            bool::from((-a).sqrt().is_some())
        );

        let (is_square, root) = F::sqrt_ratio(&a, &b);
        let ratio = a * b.invert().unwrap();
        if bool::from(is_square) {
            assert_eq!(root.square(), ratio);
        } else {
            assert_eq!(root.square(), F::ROOT_OF_UNITY * ratio);
        }
    }
    assert!(bool::from(F::ZERO.invert().is_none()));
    assert!(bool::from(F::ZERO.is_zero()));
    assert_eq!(F::ZERO.sqrt().unwrap(), F::ZERO);
    assert_eq!(value(&F::from(u64::MAX)), BigUint::from(u64::MAX));
    assert_eq!(
        F::from_str_vartime("1000000007").unwrap(),
        F::from(1_000_000_007)
    );
}

fn only_values_below_the_order_have_a_representation<F: PrimeField>() {
    let l = order();
    let below = &l - BigUint::from(1u8);
    assert_eq!(value(&element::<F>(&below)), below);
    assert_eq!(element::<F>(&below), -F::ONE);

    for n in [l.clone(), &l + BigUint::from(1u8)] {
        let mut repr = F::Repr::default();
        let bytes = n.to_bytes_le();
        repr.as_mut()[..bytes.len()].copy_from_slice(&bytes);
        assert!(bool::from(F::from_repr(repr).is_none()));
    }
    let mut repr = F::Repr::default();
    repr.as_mut().fill(0xff);
    assert!(bool::from(F::from_repr(repr).is_none()));
}

#[test]
fn decaf_scalars_are_a_prime_field() {
    the_constants_describe_the_field::<DecafScalar>();
    the_generator_has_the_full_order::<DecafScalar>();
    the_operations_match_the_integers::<DecafScalar>();
    only_values_below_the_order_have_a_representation::<DecafScalar>();
    assert_eq!(
        DecafScalar::ONE.to_repr(),
        ByteRepr({
            let mut bytes = [0; 56];
            bytes[0] = 1;
            bytes
        })
    );
}

#[test]
fn edwards_scalars_are_a_prime_field() {
    the_constants_describe_the_field::<EdwardsScalar>();
    the_generator_has_the_full_order::<EdwardsScalar>();
    the_operations_match_the_integers::<EdwardsScalar>();
    only_values_below_the_order_have_a_representation::<EdwardsScalar>();
    assert_eq!(EdwardsScalar::ONE.to_repr().0.len(), 57);
}
