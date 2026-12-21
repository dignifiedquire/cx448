//! A sequence of field operations, on reduced and unreduced elements.
#![no_main]

use cx448::hazmat::field::FieldElement;
use cx448_fuzz::{input::Input, libdecaf, pair::FieldPair};
use libfuzzer_sys::fuzz_target;

/// The operations of one input at most, so that an input cannot run for long.
const MAX_OPERATIONS: usize = 64;

/// An element, and whether an unreduced addition or subtraction made it. The operations that
/// subtract take only reduced operands, as they do in libdecaf.
#[derive(Clone, Copy)]
struct Register {
    element: FieldPair,
    is_loose: bool,
}

fn mulw(a: &FieldElement, choice: u8) -> (FieldElement, i32) {
    match choice % 6 {
        0 => (a.mulw::<-39081>(), -39081),
        1 => (a.mulw::<39081>(), 39081),
        2 => (a.mulw::<-39082>(), -39082),
        3 => (a.mulw::<1>(), 1),
        4 => (a.mulw::<-1>(), -1),
        _ => (a.mulw::<0x0fff_ffff>(), 0x0fff_ffff),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    let zero = Register {
        element: FieldPair::deserialize(&[0; 56]),
        is_loose: false,
    };
    let mut registers = [zero; 4];

    for _ in 0..MAX_OPERATIONS {
        if input.is_empty() {
            break;
        }
        let [operation, operands, argument] = input.bytes();
        let target = usize::from(operands >> 4 & 3);
        let Register {
            element: a,
            is_loose: is_a_loose,
        } = registers[usize::from(operands & 3)];
        let Register {
            element: b,
            is_loose: is_b_loose,
        } = registers[usize::from(operands >> 2 & 3)];
        let is_set = argument & 1 == 1;
        let choice = u8::from(is_set).into();
        let pair = FieldPair::new;
        let mut is_loose = false;
        let (result, operation) = match operation % 22 {
            0 => (
                FieldPair::deserialize(&input.field_bytes()),
                "gf_deserialize",
            ),
            1 => (pair(a.rust.add(&b.rust), a.c.add(&b.c)), "gf_add"),
            3 => (pair(a.rust.mul(&b.rust), a.c.mul(&b.c)), "gf_mul"),
            4 => (pair(a.rust.sqr(), a.c.sqr()), "gf_sqr"),
            5 => {
                let n = u32::from(argument % 8) + 1;
                (pair(a.rust.sqrn(n), a.c.sqrn(n)), "gf_sqrn")
            }
            6 => {
                let [low, middle] = input.bytes();
                let w = u32::from_le_bytes([low, middle, argument, operands >> 4]);
                (
                    pair(a.rust.mulw_unsigned(w), a.c.mulw_unsigned(w)),
                    "gf_mulw_unsigned",
                )
            }
            7 => {
                let (rust, w) = mulw(&a.rust, argument);
                (pair(rust, a.c.mulw(w)), "gf_mulw")
            }
            8 => {
                let (c, is_square) = a.c.isr();
                let rust = a.rust.isr();
                assert_eq!(bool::from(rust.is_square), is_square, "gf_isr");
                (pair(rust.root, c), "gf_isr")
            }
            9 => (pair(a.rust.invert(), a.c.invert()), "gf_invert"),
            11 => {
                assert_eq!(bool::from(a.rust.lobit()), a.c.lobit(), "gf_lobit");
                continue;
            }
            15 => {
                is_loose = if is_set { is_b_loose } else { is_a_loose };
                (
                    pair(
                        FieldElement::cond_sel(&a.rust, &b.rust, choice),
                        libdecaf::FieldElement::cond_sel(&a.c, &b.c, is_set),
                    ),
                    "gf_cond_sel",
                )
            }
            16 => {
                let (mut x, mut y) = (a, b);
                FieldElement::cond_swap(&mut x.rust, &mut y.rust, choice);
                libdecaf::FieldElement::cond_swap(&mut x.c, &mut y.c, is_set);
                y.check("gf_cond_swap, second element");
                is_loose = if is_set { is_b_loose } else { is_a_loose };
                (x, "gf_cond_swap")
            }
            17 => (
                pair(a.rust.strong_reduce(), a.c.strong_reduce()),
                "gf_strong_reduce",
            ),
            18 => (
                pair(a.rust.weak_reduce(), a.c.weak_reduce()),
                "gf_weak_reduce",
            ),
            _ if is_a_loose || is_b_loose => continue,
            2 => (pair(a.rust.sub(&b.rust), a.c.sub(&b.c)), "gf_sub"),
            10 => {
                assert_eq!(bool::from(a.rust.eq(&b.rust)), a.c.eq(&b.c), "gf_eq");
                continue;
            }
            12 => (pair(a.rust.mul_qnr(), a.c.mul_qnr()), "gf_mul_qnr"),
            13 => (pair(a.rust.div_qnr(), a.c.div_qnr()), "gf_div_qnr"),
            14 => (
                pair(a.rust.cond_neg(choice), a.c.cond_neg(is_set)),
                "gf_cond_neg",
            ),
            19 => {
                is_loose = true;
                (pair(a.rust.add_nr(&b.rust), a.c.add_nr(&b.c)), "gf_add_nr")
            }
            20 => {
                is_loose = true;
                (pair(a.rust.sub_nr(&b.rust), a.c.sub_nr(&b.c)), "gf_sub_nr")
            }
            _ => {
                is_loose = true;
                let amt = u32::from(argument % 3) + 2;
                (
                    pair(a.rust.subx_nr(&b.rust, amt), a.c.subx_nr(&b.c, amt)),
                    "gf_subx_nr",
                )
            }
        };
        result.check(operation);
        registers[target] = Register {
            element: result,
            is_loose,
        };
    }
});
