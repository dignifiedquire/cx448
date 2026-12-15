use fiat_crypto::p448_solinas_64::{
    fiat_p448_add, fiat_p448_carry, fiat_p448_carry_mul, fiat_p448_carry_square,
    fiat_p448_from_bytes, fiat_p448_loose_field_element, fiat_p448_opp, fiat_p448_relax,
    fiat_p448_sub, fiat_p448_tight_field_element, fiat_p448_to_bytes,
};
use proptest::prelude::*;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use super::{FieldElement, limb56::Limbs};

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
            FieldElement::from_bytes(&bytes).to_bytes(),
            Reference::from_bytes(&bytes).to_bytes()
        );
    }

    #[test]
    fn to_bytes_reduces_loose_limbs(a in limbs(60)) {
        prop_assert_eq!(FieldElement(a).to_bytes(), Reference::from_limbs(&a).to_bytes());
    }

    #[test]
    fn mul_matches_the_reference(a in limbs(60), b in limbs(60)) {
        let expected = Reference::from_limbs(&a).mul(Reference::from_limbs(&b));
        let product = &FieldElement(a) * &FieldElement(b);
        prop_assert!(product.0.iter().all(|limb| limb >> 57 == 0));
        prop_assert_eq!(product.to_bytes(), expected.to_bytes());
    }

    #[test]
    fn square_matches_the_reference(a in limbs(60)) {
        let expected = Reference::from_limbs(&a).square();
        let square = FieldElement(a).square();
        prop_assert!(square.0.iter().all(|limb| limb >> 57 == 0));
        prop_assert_eq!(square.to_bytes(), expected.to_bytes());
    }

    #[test]
    fn mul_small_matches_the_reference(a in limbs(60), b in any::<u32>()) {
        let mut factor = [0; 56];
        factor[..4].copy_from_slice(&b.to_le_bytes());
        let expected = Reference::from_limbs(&a).mul(Reference::from_bytes(&factor));
        let product = FieldElement(a).mul_small(b);
        prop_assert!(product.0.iter().all(|limb| limb >> 57 == 0));
        prop_assert_eq!(product.to_bytes(), expected.to_bytes());
    }

    #[test]
    fn add_matches_the_reference(a in limbs(59), b in limbs(59)) {
        let expected = Reference::from_limbs(&a).add(Reference::from_limbs(&b));
        prop_assert_eq!((&FieldElement(a) + &FieldElement(b)).to_bytes(), expected.to_bytes());
    }

    #[test]
    fn sub_matches_the_reference(a in limbs(63), b in limbs(57)) {
        let expected = Reference::from_limbs(&a).sub(Reference::from_limbs(&b));
        let difference = &FieldElement(a) - &FieldElement(b);
        prop_assert!(difference.0.iter().all(|limb| limb >> 57 == 0));
        prop_assert_eq!(difference.to_bytes(), expected.to_bytes());
    }

    #[test]
    fn neg_matches_the_reference(a in limbs(57)) {
        let expected = Reference::from_limbs(&a).neg();
        prop_assert_eq!((-&FieldElement(a)).to_bytes(), expected.to_bytes());
    }

    #[test]
    fn equality_ignores_the_representation(a in limbs(57)) {
        let canonical = FieldElement::from_bytes(&FieldElement(a).to_bytes());
        prop_assert!(bool::from(FieldElement(a).ct_eq(&canonical)));
        let other = &canonical + &FieldElement::ONE;
        prop_assert!(!bool::from(FieldElement(a).ct_eq(&other)));
    }

    #[test]
    fn select_takes_the_second_operand_when_set(a in limbs(57), b in limbs(57), bit in any::<bool>()) {
        let selected = FieldElement::conditional_select(
            &FieldElement(a),
            &FieldElement(b),
            Choice::from(u8::from(bit)),
        );
        prop_assert_eq!(selected.0, if bit { b } else { a });
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn invert_gives_the_multiplicative_inverse(bytes in bytes()) {
        let a = FieldElement::from_bytes(&bytes);
        let product = &a * &a.invert();
        let expected = if bool::from(a.is_zero()) {
            FieldElement::ZERO
        } else {
            FieldElement::ONE
        };
        prop_assert_eq!(product.to_bytes(), expected.to_bytes());
    }

    #[test]
    fn inverse_square_root_inverts_the_root_of_a_square(bytes in bytes()) {
        let a = FieldElement::from_bytes(&bytes);
        let square = a.square();
        let root = square.inverse_square_root();
        let expected = if bool::from(a.is_zero()) {
            FieldElement::ZERO
        } else {
            FieldElement::ONE
        };
        prop_assert_eq!((&root.square() * &square).to_bytes(), expected.to_bytes());
    }
}

#[test]
fn values_at_and_above_the_modulus_reduce() {
    let mut one_more = MODULUS;
    one_more[0] = 0;
    one_more[1..28].fill(0);
    one_more[28] = 0xff;
    assert_eq!(FieldElement::from_bytes(&MODULUS).to_bytes(), [0; 56]);
    assert_eq!(
        FieldElement::from_bytes(&one_more).to_bytes(),
        FieldElement::ONE.to_bytes()
    );
    let mut expected = [0; 56];
    expected[28] = 1;
    assert_eq!(FieldElement::from_bytes(&[0xff; 56]).to_bytes(), expected);
}

#[test]
fn is_odd_reads_the_canonical_representative() {
    assert!(!bool::from(FieldElement::from_bytes(&MODULUS).is_odd()));
    assert!(bool::from(FieldElement::ONE.is_odd()));
    assert!(!bool::from((-&FieldElement::ONE).is_odd()));
}
