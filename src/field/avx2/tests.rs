use core::array;

use proptest::prelude::*;
use subtle::Choice;

use super::{
    super::{FieldElement, arch_32},
    Avx2, FieldElementX4, HEADROOM, Limbs28, MASK, REDUCED,
};
use crate::point::{XCoordinate, XPrivateKey, decaf_x448};

const LOOSE: u32 = HEADROOM * REDUCED;

const WIDE: u32 = 1 << 31;

const SUBTRAHEND: u32 = 2 * MASK - 1;

fn avx2() -> Avx2 {
    Avx2::detect().expect("the tests of the vector field need a processor with AVX2")
}

fn x4(limbs: &[Limbs28; 4]) -> FieldElementX4 {
    FieldElementX4::from_limbs(limbs, avx2())
}

fn element(limbs: &Limbs28) -> FieldElement {
    FieldElement::literal(array::from_fn(|i| {
        u64::from(limbs[2 * i]) + (u64::from(limbs[2 * i + 1]) << 28)
    }))
}

fn bytes(limbs: &Limbs28) -> [u8; 56] {
    element(limbs).serialize()
}

fn is_below(limbs: &[Limbs28; 4], bound: u32) -> bool {
    limbs.iter().flatten().all(|limb| *limb < bound)
}

fn boundary() -> [Limbs28; 7] {
    let mut one = [0; 16];
    one[0] = 1;
    let mut p_minus_one = [MASK; 16];
    p_minus_one[0] = MASK - 1;
    p_minus_one[8] = MASK - 1;
    let mut alternating = [LOOSE - 1; 16];
    for limb in alternating.iter_mut().step_by(2) {
        *limb = 0;
    }
    [
        [0; 16],
        one,
        p_minus_one,
        [MASK; 16],
        [REDUCED - 1; 16],
        [LOOSE - 1; 16],
        alternating,
    ]
}

fn boundary_pairs() -> impl Iterator<Item = ([Limbs28; 4], [Limbs28; 4])> {
    boundary().into_iter().flat_map(|x| {
        boundary()
            .into_iter()
            .map(move |y| ([x, y, x, y], [y, y, x, x]))
    })
}

fn check_mul(a: &[Limbs28; 4], b: &[Limbs28; 4]) {
    let product = x4(a).mul(&x4(b));
    let (limbs, elements) = (product.limbs(), product.elements());
    for k in 0..4 {
        assert_eq!(limbs[k], arch_32::mul(&a[k], &b[k]), "lane {k}");
        let expected = element(&a[k]).mul(&element(&b[k]));
        assert_eq!(elements[k].serialize(), expected.serialize(), "lane {k}");
    }
    assert!(is_below(&limbs, 1 << 29));
}

fn check_sqr(a: &[Limbs28; 4]) {
    let square = x4(a).sqr();
    let (limbs, elements) = (square.limbs(), square.elements());
    for k in 0..4 {
        assert_eq!(limbs[k], arch_32::sqr(&a[k]), "lane {k}");
        let expected = element(&a[k]).sqr();
        assert_eq!(elements[k].serialize(), expected.serialize(), "lane {k}");
    }
    assert!(is_below(&limbs, 1 << 29));
}

fn check_sqr_second_pair(a: &[Limbs28; 4]) {
    let square = x4(a).sqr_second_pair();
    let (limbs, elements) = (square.limbs(), square.elements());
    for k in 2..4 {
        assert_eq!(limbs[k], arch_32::sqr(&a[k]), "lane {k}");
        let expected = element(&a[k]).sqr();
        assert_eq!(elements[k].serialize(), expected.serialize(), "lane {k}");
    }
    assert!(limbs[2..].iter().flatten().all(|limb| *limb < 1 << 29));
}

fn check_add_nr(a: &[Limbs28; 4], b: &[Limbs28; 4]) {
    let sum = x4(a).add_nr(&x4(b));
    let (limbs, elements) = (sum.limbs(), sum.elements());
    for k in 0..4 {
        assert_eq!(limbs[k], arch_32::add_raw(&a[k], &b[k]), "lane {k}");
        let expected = element(&a[k]).add(&element(&b[k]));
        assert_eq!(elements[k].serialize(), expected.serialize(), "lane {k}");
    }
}

fn check_sub_nr(a: &[Limbs28; 4], b: &[Limbs28; 4]) {
    let difference = x4(a).sub_nr(&x4(b));
    let (limbs, elements) = (difference.limbs(), difference.elements());
    for k in 0..4 {
        let biased = arch_32::bias(&arch_32::sub_raw(&a[k], &b[k]), 2);
        assert_eq!(limbs[k], arch_32::weak_reduce(&biased), "lane {k}");
        let expected = element(&a[k]).sub(&element(&b[k]).weak_reduce());
        assert_eq!(elements[k].serialize(), expected.serialize(), "lane {k}");
    }
    assert!(is_below(&limbs, REDUCED));
}

fn check_weak_reduce(a: &[Limbs28; 4]) {
    let reduced = x4(a).weak_reduce();
    let (limbs, elements) = (reduced.limbs(), reduced.elements());
    for k in 0..4 {
        assert_eq!(limbs[k], arch_32::weak_reduce(&a[k]), "lane {k}");
        assert_eq!(elements[k].serialize(), bytes(&a[k]), "lane {k}");
    }
    assert!(is_below(&limbs, REDUCED));
}

fn scalar_step(x1: &FieldElement, state: &[FieldElement; 4]) -> [FieldElement; 4] {
    let [x2, z2, x3, z3] = state.each_ref().map(FieldElement::weak_reduce);
    let x1 = x1.weak_reduce();
    let a = x2.add_nr(&z2);
    let b = x2.sub_nr(&z2);
    let d = x3.sub_nr(&z3);
    let da = a.mul(&d);
    let c = z3.add_nr(&x3);
    let cb = b.mul(&c);
    let aa = a.sqr();
    let bb = b.sqr();
    let e = aa.sub_nr(&bb);
    [
        aa.mul(&bb),
        e.mul(&e.mulw::<39_081>().add_nr(&aa)),
        da.add_nr(&cb).sqr(),
        x1.mul(&da.sub_nr(&cb).sqr()),
    ]
}

fn check_ladder_step(state: &[Limbs28; 4], x1: &Limbs28) {
    let one = array::from_fn(|i| u32::from(i == 0));
    let base = x4(&[[0; 16], [0; 16], one, *x1]);
    let next = x4(state).ladder_step(&base);
    let (limbs, elements) = (next.limbs(), next.elements());
    let expected = scalar_step(&element(x1), &state.each_ref().map(element));
    for k in 0..4 {
        assert_eq!(elements[k].serialize(), expected[k].serialize(), "lane {k}");
    }
    assert!(is_below(&limbs, 1 << 29));
}

fn x448_four_way(scalar: &[u8; 56], u: &[u8; 56]) -> [u8; 56] {
    let mut scalar = *scalar;
    scalar[0] &= 252;
    scalar[55] |= 128;
    let x1 = FieldElement::deserialize_reduce(u);
    let (zero, one) = (FieldElement::ZERO, FieldElement::ONE);
    let base = FieldElementX4::new(&[zero, zero, one, x1], avx2());
    let mut state = FieldElementX4::new(&[one, zero, x1, one], avx2());
    let mut swap = 0;
    for t in (0..448).rev() {
        let bit = (scalar[t / 8] >> (t % 8)) & 1;
        state.cond_swap_pairs(Choice::from(swap ^ bit));
        swap = bit;
        state = state.ladder_step(&base);
    }
    state.cond_swap_pairs(Choice::from(swap));
    let [x2, z2, _, _] = state.elements();
    x2.mul(&z2.invert()).serialize()
}

fn limb(bound: u32) -> impl Strategy<Value = u32> {
    prop_oneof![
        4 => 0..bound,
        1 => Just(0),
        1 => Just(1),
        1 => Just(MASK - 1),
        1 => Just(MASK),
        1 => Just(MASK + 1),
        1 => Just(bound - 1),
    ]
}

fn lanes(bound: u32) -> impl Strategy<Value = [Limbs28; 4]> {
    prop::collection::vec(limb(bound), 64)
        .prop_map(|limbs| array::from_fn(|k| array::from_fn(|i| limbs[16 * k + i])))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn mul_matches_the_scalar_backends(a in lanes(LOOSE), b in lanes(LOOSE)) {
        check_mul(&a, &b);
    }

    #[test]
    fn sqr_matches_the_scalar_backends(a in lanes(LOOSE)) {
        check_sqr(&a);
    }

    #[test]
    fn sqr_second_pair_matches_the_scalar_backends(a in lanes(LOOSE)) {
        check_sqr_second_pair(&a);
    }

    #[test]
    fn sqrn_repeats_the_squaring(a in lanes(LOOSE), n in 1u32..9) {
        let limbs = x4(&a).sqrn(n).limbs();
        for k in 0..4 {
            let mut expected = a[k];
            for _ in 0..n {
                expected = arch_32::sqr(&expected);
            }
            prop_assert_eq!(limbs[k], expected);
        }
    }

    #[test]
    fn add_nr_matches_the_scalar_backends(a in lanes(LOOSE), b in lanes(LOOSE)) {
        check_add_nr(&a, &b);
    }

    #[test]
    fn sub_nr_matches_the_scalar_backends(a in lanes(LOOSE), b in lanes(SUBTRAHEND)) {
        check_sub_nr(&a, &b);
    }

    #[test]
    fn weak_reduce_matches_the_scalar_backends(a in lanes(WIDE)) {
        check_weak_reduce(&a);
    }

    #[test]
    fn new_reduces_and_elements_returns_the_values(a in lanes(WIDE)) {
        let elements = a.each_ref().map(element);
        let packed = FieldElementX4::new(&elements, avx2());
        prop_assert!(is_below(&packed.limbs(), REDUCED));
        for (unpacked, limbs) in packed.elements().iter().zip(&a) {
            prop_assert_eq!(unpacked.serialize(), bytes(limbs));
        }
    }

    #[test]
    fn ladder_step_matches_the_scalar_step(state in lanes(SUBTRAHEND), x1 in lanes(LOOSE)) {
        check_ladder_step(&state, &x1[0]);
    }

    #[test]
    fn cond_swap_pairs_follows_the_choice(a in lanes(WIDE), bit in any::<bool>()) {
        let mut swapped = x4(&a);
        swapped.cond_swap_pairs(Choice::from(u8::from(bit)));
        let [a0, a1, a2, a3] = a;
        prop_assert_eq!(swapped.limbs(), if bit { [a2, a3, a0, a1] } else { a });
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn ladder_steps_compute_x448(scalar in any::<[u8; 56]>(), u in any::<[u8; 56]>()) {
        let expected = decaf_x448(&XCoordinate(u), &XPrivateKey(scalar)).into_option();
        prop_assert_eq!(Some(x448_four_way(&scalar, &u)), expected.map(|x| x.0));
    }
}

#[test]
fn the_processor_supports_avx2() {
    assert!(Avx2::detect().is_some());
}

#[test]
fn new_puts_element_k_in_lane_k() {
    let elements = [1, 2, 3, 4].map(|x| FieldElement::literal([x, 0, 0, 0, 0, 0, 0, 0]));
    let limbs = FieldElementX4::new(&elements, avx2()).limbs();
    assert_eq!(limbs.map(|lane| lane[0]), [1, 2, 3, 4]);
}

#[test]
fn mul_and_sqr_match_at_the_boundary() {
    for (a, b) in boundary_pairs() {
        check_mul(&a, &b);
        check_sqr(&a);
        check_sqr_second_pair(&a);
    }
}

#[test]
fn add_nr_and_sub_nr_match_at_the_boundary() {
    for (a, b) in boundary_pairs() {
        check_add_nr(&a, &b);
        if is_below(&b, SUBTRAHEND) {
            check_sub_nr(&a, &b);
        }
    }
    check_sub_nr(&[[0; 16]; 4], &[[SUBTRAHEND - 1; 16]; 4]);
}

#[test]
fn ladder_step_matches_at_the_boundary() {
    let largest = [[SUBTRAHEND - 1; 16]; 4];
    let states = boundary_pairs().flat_map(|(a, b)| [a, b]).chain([largest]);
    for state in states.filter(|state| is_below(state, SUBTRAHEND)) {
        for x1 in boundary() {
            check_ladder_step(&state, &x1);
        }
    }
}

#[test]
fn sub_nr_takes_a_product_as_the_subtrahend() {
    let loose = x4(&[[LOOSE - 1; 16]; 4]);
    let product = loose.mul(&loose).limbs();
    check_sub_nr(&[[0; 16]; 4], &product);
    check_sub_nr(&product, &product);
}

#[test]
fn weak_reduce_carries_out_of_every_limb() {
    let all = [[WIDE - 1; 16]; 4];
    check_weak_reduce(&all);
    let reduced = arch_32::weak_reduce(&all[0]);
    assert!(
        reduced
            .iter()
            .zip(all[0])
            .all(|(limb, wide)| *limb != wide & MASK)
    );
    for (a, _) in boundary_pairs() {
        check_weak_reduce(&a);
    }
}
