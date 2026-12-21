//! A sequence of scalar operations, on reduced and unreduced scalars.
#![no_main]

use cx448::hazmat::scalar::Scalar;
use cx448_fuzz::{input::Input, libdecaf, pair::ScalarPair};
use libfuzzer_sys::fuzz_target;

/// The operations of one input at most, so that an input cannot run for long.
const MAX_OPERATIONS: usize = 64;

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    let zero = ScalarPair::new(Scalar::ZERO, libdecaf::Scalar::set_unsigned(0));
    let mut registers = [zero; 4];

    for _ in 0..MAX_OPERATIONS {
        if input.is_empty() {
            break;
        }
        let [operation, operands] = input.bytes();
        let a = registers[usize::from(operands & 3)];
        let b = registers[usize::from(operands >> 2 & 3)];
        let (result, operation) = match operation % 11 {
            0 => {
                let ser = input.scalar_bytes();
                let (c, is_canonical) = libdecaf::Scalar::decode(&ser);
                let rust = Scalar::decode(&ser);
                assert_eq!(bool::from(rust.is_some()), is_canonical, "scalar_decode");
                (
                    ScalarPair::new(Scalar::decode_reduce(&ser), c),
                    "scalar_decode",
                )
            }
            1 => {
                // Whole edge values first, then a last one cut to any length.
                let len = usize::from(input.byte());
                let mut ser = Vec::new();
                while ser.len() < len {
                    ser.extend_from_slice(&input.scalar_bytes());
                }
                ser.truncate(len);
                (ScalarPair::decode_long(&ser), "scalar_decode_long")
            }
            2 => (
                ScalarPair::new(a.rust.add(&b.rust), a.c.add(&b.c)),
                "scalar_add",
            ),
            3 => (
                ScalarPair::new(a.rust.sub(&b.rust), a.c.sub(&b.c)),
                "scalar_sub",
            ),
            4 => (
                ScalarPair::new(a.rust.mul(&b.rust), a.c.mul(&b.c)),
                "scalar_mul",
            ),
            5 => {
                let (c, is_nonzero) = a.c.invert();
                let rust: Option<_> = a.rust.invert().into();
                assert_eq!(rust.is_some(), is_nonzero, "scalar_invert");
                let Some(rust) = rust else { continue };
                (ScalarPair::new(rust, c), "scalar_invert")
            }
            6 => (ScalarPair::new(a.rust.halve(), a.c.halve()), "scalar_halve"),
            7 => {
                let word = u64::from_le_bytes(input.bytes());
                let pair = ScalarPair::new(
                    Scalar::set_unsigned(word),
                    libdecaf::Scalar::set_unsigned(word),
                );
                (pair, "scalar_set_unsigned")
            }
            8 => {
                let pick_b = input.byte() & 1 == 1;
                let pair = ScalarPair::new(
                    Scalar::cond_sel(&a.rust, &b.rust, u8::from(pick_b).into()),
                    libdecaf::Scalar::cond_sel(&a.c, &b.c, pick_b),
                );
                (pair, "scalar_cond_sel")
            }
            9 => {
                assert_eq!(bool::from(a.rust.eq(&b.rust)), a.c.eq(&b.c), "scalar_eq");
                continue;
            }
            // The sum of unreduced scalars depends on the width of a limb. This build of
            // libdecaf has limbs of 64 bits.
            _ if cfg!(cpubits = "32") => continue,
            _ => {
                // No decoder returns limbs at or above the group order, so they are set here.
                let ser = input.scalar_bytes();
                let limbs = ser
                    .as_chunks()
                    .0
                    .try_into()
                    .expect("56 bytes are seven chunks");
                let limbs: [[u8; 8]; 7] = limbs;
                let limbs = limbs.map(u64::from_le_bytes);
                let pair =
                    ScalarPair::new(Scalar::literal(limbs), libdecaf::Scalar::from_limbs(limbs));
                (pair, "unreduced limbs")
            }
        };
        result.check(operation);
        registers[usize::from(operands >> 4 & 3)] = result;
    }
});
