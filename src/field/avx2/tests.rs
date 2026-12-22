#[cfg(feature = "zeroize")]
extern crate alloc;

#[cfg(feature = "zeroize")]
use alloc::{format, string::String};
use core::array;

use proptest::prelude::*;
use subtle::Choice;

use super::{
    super::{FieldElement, arch_32},
    Avx2, FieldElementX4, HEADROOM, LadderScratch, Limbs28, MASK, REDUCED,
};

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
    let mut next = x4(state);
    next.ladder_step(&base, &mut LadderScratch::new(avx2()));
    let (limbs, elements) = (next.limbs(), next.elements());
    let expected = scalar_step(&element(x1), &state.each_ref().map(element));
    for k in 0..4 {
        assert_eq!(elements[k].serialize(), expected[k].serialize(), "lane {k}");
    }
    assert!(is_below(&limbs, 1 << 29));
}

#[cfg(feature = "zeroize")]
fn scratch_values(scratch: &LadderScratch) -> [String; 7] {
    let LadderScratch {
        abdc,
        abab,
        products,
        h,
        factors,
        squares,
        left,
    } = scratch;
    [abdc, abab, products, h, factors, squares, left].map(|value| format!("{value:?}"))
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
    fn sqr_second_pair_matches_the_scalar_backends(a in lanes(LOOSE)) {
        check_sqr_second_pair(&a);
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
fn mul_and_sqr_second_pair_match_at_the_boundary() {
    for (a, b) in boundary_pairs() {
        check_mul(&a, &b);
        check_sqr_second_pair(&a);
    }
}

#[test]
fn ladder_step_matches_at_the_boundary() {
    let largest = [[SUBTRAHEND - 1; 16]; 4];
    let zero_minus_largest = [[0; 16], largest[0], [0; 16], largest[0]];
    let states = boundary_pairs()
        .flat_map(|(a, b)| [a, b])
        .chain([largest, zero_minus_largest]);
    for state in states.filter(|state| is_below(state, SUBTRAHEND)) {
        for x1 in boundary() {
            check_ladder_step(&state, &x1);
        }
    }
}

#[test]
fn mul_and_sqr_second_pair_match_with_the_largest_limbs_in_one_half() {
    let low: Limbs28 = array::from_fn(|i| if i < 8 { LOOSE - 1 } else { 0 });
    let high: Limbs28 = array::from_fn(|i| if i < 8 { 0 } else { LOOSE - 1 });
    let ends: Limbs28 = array::from_fn(|i| {
        if i % 8 == 0 || i % 8 == 7 {
            LOOSE - 1
        } else {
            0
        }
    });
    for a in [low, high, ends] {
        for b in [low, high, ends, [LOOSE - 1; 16]] {
            check_mul(&[a, b, a, b], &[b, b, a, a]);
        }
        check_sqr_second_pair(&[a, a, a, a]);
    }
}

#[test]
fn ladder_step_keeps_its_bounds_over_many_steps_from_the_largest_state() {
    let one: Limbs28 = array::from_fn(|i| u32::from(i == 0));
    for x1 in [[LOOSE - 1; 16], [MASK; 16], [REDUCED - 1; 16]] {
        let base = x4(&[[0; 16], [0; 16], one, x1]);
        let mut state = [[SUBTRAHEND - 1; 16]; 4];
        for step in 0..448 {
            check_ladder_step(&state, &x1);
            let mut next = x4(&state);
            next.ladder_step(&base, &mut LadderScratch::new(avx2()));
            next.cond_swap_pairs(Choice::from(u8::from(step % 3 == 0)));
            state = next.limbs();
            assert!(is_below(&state, (1 << 28) + (1 << 10)), "step {step}");
        }
    }
}

cpubits::cpubits! {
    16 | 32 => {}
    64 => {
        #[test]
        fn new_converts_limbs_at_the_largest_value_of_its_bound() {
            let top = (1 << 60) - 1;
            let patterns: [[u64; 8]; 4] = [
                [top; 8],
                array::from_fn(|i| if i % 2 == 0 { top } else { 0 }),
                array::from_fn(|i| if i == 7 { top } else { 1 }),
                array::from_fn(|i| if i == 4 { top } else { (1 << 56) - 1 }),
            ];
            let elements = patterns.map(FieldElement::literal);
            let packed = FieldElementX4::new(&elements, avx2());
            assert!(is_below(&packed.limbs(), REDUCED));
            for (unpacked, element) in packed.elements().iter().zip(&elements) {
                assert_eq!(unpacked.serialize(), element.serialize());
            }
        }
    }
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

#[cfg(feature = "zeroize")]
#[test]
fn zeroize_clears_every_value_a_ladder_step_leaves_in_its_scratch() {
    use zeroize::Zeroize;

    let zero = scratch_values(&LadderScratch::new(avx2()));
    let one = array::from_fn(|i| u32::from(i == 0));
    let base = x4(&[[0; 16], [0; 16], one, [MASK - 1; 16]]);
    let mut state = x4(&[[3; 16], [5; 16], [7; 16], [11; 16]]);
    let mut scratch = LadderScratch::new(avx2());
    state.ladder_step(&base, &mut scratch);
    for (value, zero) in scratch_values(&scratch).iter().zip(&zero) {
        assert_ne!(value, zero);
    }

    scratch.zeroize();
    assert_eq!(scratch_values(&scratch), zero);
}
