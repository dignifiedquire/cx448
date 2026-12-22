use fiat_crypto::p448_solinas_64::{
    fiat_p448_add, fiat_p448_carry, fiat_p448_carry_mul, fiat_p448_carry_square,
    fiat_p448_from_bytes, fiat_p448_loose_field_element, fiat_p448_opp, fiat_p448_relax,
    fiat_p448_sub, fiat_p448_tight_field_element, fiat_p448_to_bytes,
};
use num_bigint::BigUint;
use proptest::prelude::*;
use subtle::Choice;

use super::{
    FieldElement,
    arch::{LOOSE, MAX_FACTOR},
};

/// Limbs of 56 bits.
type Limbs = [u64; 8];

fn limbs56(a: &FieldElement) -> Limbs {
    super::arch::limbs56(&a.0)
}

const MASK: u64 = (1 << 56) - 1;

const MODULUS: [u8; 56] = {
    let mut bytes = [0xff; 56];
    bytes[28] = 0xfe;
    bytes
};

#[derive(Clone, Copy)]
struct Reference(fiat_p448_tight_field_element);

impl Reference {
    fn relax(self) -> fiat_p448_loose_field_element {
        let mut out = fiat_p448_loose_field_element([0; 8]);
        fiat_p448_relax(&mut out, &self.0);
        out
    }

    fn carry(loose: &fiat_p448_loose_field_element) -> Self {
        let mut out = fiat_p448_tight_field_element([0; 8]);
        fiat_p448_carry(&mut out, loose);
        Self(out)
    }

    fn from_bytes(bytes: &[u8; 56]) -> Self {
        let mut out = fiat_p448_tight_field_element([0; 8]);
        fiat_p448_from_bytes(&mut out, bytes);
        Self(out)
    }

    // The part of a limb above 56 bits moves up by one limb.
    fn from_limbs(limbs: &Limbs) -> Self {
        let low = fiat_p448_tight_field_element(limbs.map(|limb| limb & MASK));
        let [h0, h1, h2, h3, h4, h5, h6, h7] = limbs.map(|limb| limb >> 56);
        let high = fiat_p448_tight_field_element([h7, h0, h1, h2, h3 + h7, h4, h5, h6]);
        Self(low).add(Self(high))
    }

    fn to_bytes(self) -> [u8; 56] {
        let mut out = [0; 56];
        fiat_p448_to_bytes(&mut out, &self.0);
        out
    }

    fn add(self, rhs: Self) -> Self {
        let mut out = fiat_p448_loose_field_element([0; 8]);
        fiat_p448_add(&mut out, &self.0, &rhs.0);
        Self::carry(&out)
    }

    fn sub(self, rhs: Self) -> Self {
        let mut out = fiat_p448_loose_field_element([0; 8]);
        fiat_p448_sub(&mut out, &self.0, &rhs.0);
        Self::carry(&out)
    }

    fn neg(self) -> Self {
        let mut out = fiat_p448_loose_field_element([0; 8]);
        fiat_p448_opp(&mut out, &self.0);
        Self::carry(&out)
    }

    fn mul(self, rhs: Self) -> Self {
        let mut out = fiat_p448_tight_field_element([0; 8]);
        fiat_p448_carry_mul(&mut out, &self.relax(), &rhs.relax());
        Self(out)
    }

    fn square(self) -> Self {
        let mut out = fiat_p448_tight_field_element([0; 8]);
        fiat_p448_carry_square(&mut out, &self.relax());
        Self(out)
    }
}

fn limb(bits: u32) -> impl Strategy<Value = u64> {
    let max = (1u64 << bits) - 1;
    prop_oneof![
        4 => 0..=max,
        1 => Just(0),
        1 => Just(1),
        1 => Just(MASK - 1),
        1 => Just(MASK),
        1 => Just(MASK + 1),
        1 => Just(max),
    ]
}

fn limbs(bits: u32) -> impl Strategy<Value = Limbs> {
    prop::array::uniform8(limb(bits))
}

fn factor(max: u32) -> impl Strategy<Value = u32> {
    prop_oneof![
        4 => 0..=max,
        1 => Just(max),
    ]
}

fn residue(a: &BigUint) -> [u8; 56] {
    let residue = (a % BigUint::from_bytes_le(&MODULUS)).to_bytes_le();
    let mut out = [0; 56];
    out[..residue.len()].copy_from_slice(&residue);
    out
}

fn bytes() -> impl Strategy<Value = [u8; 56]> {
    prop_oneof![
        4 => prop::collection::vec(any::<u8>(), 56).prop_map(|v| {
            let mut out = [0; 56];
            out.copy_from_slice(&v);
            out
        }),
        1 => Just([0; 56]),
        1 => Just([0xff; 56]),
        1 => Just(MODULUS),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn bytes_round_trip_to_the_canonical_representative(bytes in bytes()) {
        prop_assert_eq!(
            FieldElement::deserialize_reduce(&bytes).serialize(),
            Reference::from_bytes(&bytes).to_bytes()
        );
    }

    #[test]
    fn deserialize_reports_canonical_bytes(bytes in bytes()) {
        let is_canonical = FieldElement::deserialize(&bytes).is_some();
        prop_assert_eq!(
            bool::from(is_canonical),
            Reference::from_bytes(&bytes).to_bytes() == bytes
        );
    }

    #[test]
    fn serialize_reduces_loose_limbs(a in limbs(LOOSE)) {
        prop_assert_eq!(FieldElement::literal(a).serialize(), Reference::from_limbs(&a).to_bytes());
    }

    #[test]
    fn mul_matches_the_reference(a in limbs(LOOSE), b in limbs(LOOSE)) {
        let expected = Reference::from_limbs(&a).mul(Reference::from_limbs(&b));
        let product = FieldElement::literal(a).mul(&FieldElement::literal(b));
        prop_assert!(limbs56(&product).iter().all(|limb| limb >> 57 == 0));
        prop_assert_eq!(product.serialize(), expected.to_bytes());
    }

    #[test]
    fn sqr_matches_the_reference(a in limbs(LOOSE)) {
        let expected = Reference::from_limbs(&a).square();
        let square = FieldElement::literal(a).sqr();
        prop_assert!(limbs56(&square).iter().all(|limb| limb >> 57 == 0));
        prop_assert_eq!(square.serialize(), expected.to_bytes());
    }

    #[test]
    fn mulw_unsigned_matches_the_reference(a in limbs(LOOSE), b in factor(MAX_FACTOR)) {
        let mut factor = [0; 56];
        factor[..4].copy_from_slice(&b.to_le_bytes());
        let expected = Reference::from_limbs(&a).mul(Reference::from_bytes(&factor));
        let product = FieldElement::literal(a).mulw_unsigned(b);
        prop_assert!(limbs56(&product).iter().all(|limb| limb >> 57 == 0));
        prop_assert_eq!(product.serialize(), expected.to_bytes());
    }

    #[test]
    fn add_matches_the_reference(a in limbs(LOOSE - 1), b in limbs(LOOSE - 1)) {
        let expected = Reference::from_limbs(&a).add(Reference::from_limbs(&b));
        let (a, b) = (FieldElement::literal(a), FieldElement::literal(b));
        prop_assert_eq!(a.add(&b).serialize(), expected.to_bytes());
        prop_assert_eq!(a.add_nr(&b).serialize(), expected.to_bytes());
    }

    #[test]
    fn sub_matches_the_reference(a in limbs(LOOSE - 1), b in limbs(56), amt in 2u32..4) {
        let expected = Reference::from_limbs(&a).sub(Reference::from_limbs(&b));
        let (a, b) = (FieldElement::literal(a), FieldElement::literal(b));
        prop_assert_eq!(a.sub(&b).serialize(), expected.to_bytes());
        prop_assert_eq!(a.sub_nr(&b).serialize(), expected.to_bytes());
        prop_assert_eq!(a.subx_nr(&b, amt).serialize(), expected.to_bytes());
    }

    #[test]
    fn negations_match_the_reference(a in limbs(56)) {
        let expected = Reference::from_limbs(&a).neg().to_bytes();
        let a = FieldElement::literal(a);
        prop_assert_eq!(FieldElement::ZERO.sub(&a).serialize(), expected);
        prop_assert_eq!(a.mul_qnr().serialize(), expected);
        prop_assert_eq!(a.div_qnr().serialize(), expected);
    }

    #[test]
    fn eq_ignores_the_representation(a in limbs(56)) {
        let canonical = FieldElement::deserialize_reduce(&FieldElement::literal(a).serialize());
        prop_assert!(bool::from(FieldElement::literal(a).eq(&canonical)));
        let other = canonical.add(&FieldElement::ONE);
        prop_assert!(!bool::from(FieldElement::literal(a).eq(&other)));
    }

    #[test]
    fn cond_sel_takes_the_second_operand_when_set(a in limbs(56), b in limbs(56), bit in any::<bool>()) {
        let choice = Choice::from(u8::from(bit));
        let selected = FieldElement::cond_sel(&FieldElement::literal(a), &FieldElement::literal(b), choice);
        prop_assert_eq!(limbs56(&selected), if bit { b } else { a });
    }

    #[test]
    fn sqrn_repeats_the_squaring(a in limbs(56), n in 1u32..9) {
        let mut expected = FieldElement::literal(a);
        for _ in 0..n {
            expected = expected.sqr();
        }
        prop_assert_eq!(FieldElement::literal(a).sqrn(n).serialize(), expected.serialize());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn invert_gives_the_multiplicative_inverse(bytes in bytes()) {
        let a = FieldElement::deserialize_reduce(&bytes);
        let is_zero = bool::from(a.eq(&FieldElement::ZERO));
        let expected = if is_zero { FieldElement::ZERO } else { FieldElement::ONE };
        prop_assert_eq!(a.mul(&a.invert()).serialize(), expected.serialize());
    }

    #[test]
    fn isr_inverts_the_root_of_a_square(bytes in bytes()) {
        let a = FieldElement::deserialize_reduce(&bytes);
        let is_zero = bool::from(a.eq(&FieldElement::ZERO));
        let square = a.sqr();
        let super::InverseSquareRoot { root, is_square } = square.isr();
        let expected = if is_zero { FieldElement::ZERO } else { FieldElement::ONE };
        prop_assert_eq!(bool::from(is_square), !is_zero);
        prop_assert_eq!(root.sqr().mul(&square).serialize(), expected.serialize());
    }

    #[test]
    fn isr_reports_a_non_square(bytes in bytes()) {
        let a = FieldElement::deserialize_reduce(&bytes);
        prop_assume!(!bool::from(a.eq(&FieldElement::ZERO)));
        let non_square = a.sqr().mul_qnr();
        let super::InverseSquareRoot { root, is_square } = non_square.isr();
        prop_assert!(!bool::from(is_square));
        prop_assert_eq!(
            root.sqr().mul(&non_square).serialize(),
            FieldElement::ZERO.sub(&FieldElement::ONE).serialize()
        );
    }

    #[test]
    fn mulw_follows_the_sign(a in limbs(56)) {
        let a = FieldElement::literal(a);
        let positive = a.mulw_unsigned(39081);
        prop_assert_eq!(a.mulw::<39081>().serialize(), positive.serialize());
        prop_assert_eq!(
            a.mulw::<{ -39081 }>().serialize(),
            FieldElement::ZERO.sub(&positive).serialize()
        );
        prop_assert_eq!(a.mulw::<0>().serialize(), [0; 56]);
    }

    #[test]
    fn cond_neg_and_cond_swap_follow_the_choice(a in limbs(56), b in limbs(56), bit in any::<bool>()) {
        let choice = Choice::from(u8::from(bit));
        let negated = FieldElement::literal(a).cond_neg(choice);
        let expected = if bit { FieldElement::ZERO.sub(&FieldElement::literal(a)) } else { FieldElement::literal(a) };
        prop_assert_eq!(negated.serialize(), expected.serialize());
        let (mut x, mut y) = (FieldElement::literal(a), FieldElement::literal(b));
        FieldElement::cond_swap(&mut x, &mut y, choice);
        prop_assert_eq!((limbs56(&x), limbs56(&y)), if bit { (b, a) } else { (a, b) });
    }
}

#[test]
fn deserialize_accepts_only_values_below_the_modulus() {
    let mut below = MODULUS;
    below[0] = 0xfe;
    assert!(bool::from(FieldElement::deserialize(&MODULUS).is_none()));
    assert_eq!(
        FieldElement::deserialize_reduce(&MODULUS).serialize(),
        [0; 56]
    );
    assert_eq!(
        FieldElement::deserialize(&below).unwrap().serialize(),
        below
    );
    assert!(bool::from(FieldElement::deserialize(&[0xff; 56]).is_none()));
    assert!(bool::from(FieldElement::deserialize(&[0; 56]).is_some()));
}

#[test]
fn values_above_the_modulus_reduce() {
    let mut expected = [0; 56];
    expected[28] = 1;
    assert_eq!(
        FieldElement::deserialize_reduce(&[0xff; 56]).serialize(),
        expected
    );
}

#[test]
fn lobit_reads_the_canonical_representative() {
    assert!(!bool::from(
        FieldElement::deserialize_reduce(&MODULUS).lobit()
    ));
    assert!(bool::from(FieldElement::ONE.lobit()));
    assert!(!bool::from(
        FieldElement::ZERO.sub(&FieldElement::ONE).lobit()
    ));
}

macro_rules! arch_tests {
    ($arch:ident) => {
        mod $arch {
            use core::array;

            use num_bigint::BigUint;
            use proptest::prelude::*;

            use super::{
                super::$arch::{
                    LIMB_BITS, LIMB_BOUND, LOOSE, Limbs, MAX_FACTOR, add_raw, bias, limbs56,
                    literal, mul, mulw_unsigned, sqr, sub_raw, weak_reduce,
                },
                Reference, factor, limbs, residue,
            };

            fn bytes(a: &Limbs) -> [u8; 56] {
                Reference::from_limbs(&limbs56(a)).to_bytes()
            }

            fn limbs_up_to_the_bound() -> impl Strategy<Value = Limbs> {
                let at_the_bound: Limbs = array::from_fn(|_| LIMB_BOUND - 1);
                prop_oneof![
                    4 => prop::array::uniform(prop_oneof![
                        1 => 0..LIMB_BOUND,
                        1 => Just(LIMB_BOUND - 1),
                    ]),
                    1 => Just(at_the_bound),
                ]
            }

            fn integer(a: &Limbs) -> BigUint {
                a.iter()
                    .rev()
                    .fold(BigUint::ZERO, |sum, limb| (sum << LIMB_BITS) + BigUint::from(*limb))
            }

            proptest! {
                #![proptest_config(ProptestConfig::with_cases(2000))]

                #[test]
                fn mul_matches_the_reference(a in limbs(LOOSE), b in limbs(LOOSE)) {
                    let expected = Reference::from_limbs(&a).mul(Reference::from_limbs(&b));
                    let product = mul(&literal(a), &literal(b));
                    prop_assert!(limbs56(&product).iter().all(|limb| limb >> 57 == 0));
                    prop_assert_eq!(bytes(&product), expected.to_bytes());
                }

                #[test]
                fn sqr_matches_the_reference(a in limbs(LOOSE)) {
                    let expected = Reference::from_limbs(&a).square();
                    let square = sqr(&literal(a));
                    prop_assert!(limbs56(&square).iter().all(|limb| limb >> 57 == 0));
                    prop_assert_eq!(bytes(&square), expected.to_bytes());
                }

                #[test]
                fn mul_matches_the_integers_up_to_the_limb_bound(
                    a in limbs_up_to_the_bound(),
                    b in limbs_up_to_the_bound(),
                ) {
                    let expected = integer(&a) * integer(&b);
                    prop_assert_eq!(bytes(&mul(&a, &b)), residue(&expected));
                }

                #[test]
                fn sqr_matches_the_integers_up_to_the_limb_bound(a in limbs_up_to_the_bound()) {
                    let expected = integer(&a) * integer(&a);
                    prop_assert_eq!(bytes(&sqr(&a)), residue(&expected));
                }

                #[test]
                fn mulw_unsigned_matches_the_reference(a in limbs(LOOSE), b in factor(MAX_FACTOR)) {
                    let mut factor = [0; 56];
                    factor[..4].copy_from_slice(&b.to_le_bytes());
                    let expected = Reference::from_limbs(&a).mul(Reference::from_bytes(&factor));
                    let product = mulw_unsigned(&literal(a), b);
                    prop_assert!(limbs56(&product).iter().all(|limb| limb >> 57 == 0));
                    prop_assert_eq!(bytes(&product), expected.to_bytes());
                }

                #[test]
                fn add_raw_matches_the_reference(a in limbs(LOOSE - 1), b in limbs(LOOSE - 1)) {
                    let expected = Reference::from_limbs(&a).add(Reference::from_limbs(&b));
                    let sum = add_raw(&literal(a), &literal(b));
                    prop_assert_eq!(bytes(&weak_reduce(&sum)), expected.to_bytes());
                }

                #[test]
                fn sub_raw_and_bias_match_the_reference(a in limbs(LOOSE - 1), b in limbs(56)) {
                    let expected = Reference::from_limbs(&a).sub(Reference::from_limbs(&b));
                    let difference = bias(&sub_raw(&literal(a), &literal(b)), 2);
                    prop_assert_eq!(bytes(&weak_reduce(&difference)), expected.to_bytes());
                }
            }
        }
    };
}

arch_tests!(arch_32);
arch_tests!(arch_ref64);
arch_tests!(arch_x86_64);
