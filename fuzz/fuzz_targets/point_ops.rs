//! A sequence of point operations and scalar multiplications, on fuzzed points and scalars.
#![no_main]

use cx448::hazmat::{point::Point, scalar::Scalar};
use cx448_fuzz::{
    input::Input,
    libdecaf,
    pair::{PointPair, ScalarPair},
};
use libfuzzer_sys::fuzz_target;

/// The operations of one input at most, so that an input cannot run for long.
const MAX_OPERATIONS: usize = 16;

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    let mut points = [PointPair::base(); 4];
    let mut scalars = [ScalarPair::decode_long(&[1]); 4];

    for _ in 0..MAX_OPERATIONS {
        if input.is_empty() {
            break;
        }
        let [operation, operands, more_operands] = input.bytes();
        let target = usize::from(operands >> 6);
        let (p, q, r) = (
            points[usize::from(operands & 3)],
            points[usize::from(operands >> 2 & 3)],
            points[usize::from(more_operands >> 4 & 3)],
        );
        let (s, t) = (
            scalars[usize::from(more_operands & 3)],
            scalars[usize::from(more_operands >> 2 & 3)],
        );
        let (result, operation) = match operation % 16 {
            0 => (PointPair::arbitrary(&mut input), "a new point"),
            1 => {
                scalars[target] = ScalarPair::arbitrary(&mut input);
                continue;
            }
            2 => (
                PointPair::new(p.rust.point_add(&q.rust), p.c.point_add(&q.c)),
                "point_add",
            ),
            3 => (
                PointPair::new(p.rust.point_sub(&q.rust), p.c.point_sub(&q.c)),
                "point_sub",
            ),
            4 => (
                PointPair::new(p.rust.point_double(), p.c.point_double()),
                "point_double",
            ),
            5 => (
                PointPair::new(p.rust.point_negate(), p.c.point_negate()),
                "point_negate",
            ),
            6 => (
                PointPair::new(p.rust.point_scalarmul(&s.rust), p.c.point_scalarmul(&s.c)),
                "point_scalarmul",
            ),
            7 => (
                PointPair::new(
                    p.rust.point_double_scalarmul(&s.rust, &q.rust, &t.rust),
                    p.c.point_double_scalarmul(&s.c, &q.c, &t.c),
                ),
                "point_double_scalarmul",
            ),
            8 => {
                let rust = p.rust.point_dual_scalarmul(&s.rust, &t.rust);
                let c = p.c.point_dual_scalarmul(&s.c, &t.c);
                PointPair::new(rust.1, c.1).check("point_dual_scalarmul, second output");
                (PointPair::new(rust.0, c.0), "point_dual_scalarmul")
            }
            9 => (
                PointPair::new(
                    Point::precomputed_scalarmul(&Point::precompute(&p.rust), &s.rust),
                    p.c.precompute_and_scalarmul(&s.c),
                ),
                "precompute and precomputed_scalarmul",
            ),
            10 => (
                PointPair::precomputed_base_scalarmul(&s),
                "precomputed_scalarmul",
            ),
            11 => {
                let rust = Point::base_double_scalarmul_non_secret(&s.rust, &p.rust, &t.rust);
                let mut c = libdecaf::Point::base_double_scalarmul_non_secret(&s.c, &p.c, &t.c);
                // libdecaf returns the identity for a zero second scalar, whatever the first
                // one is. cx448 returns the first scalar times the generator.
                if bool::from(t.rust.eq(&Scalar::ZERO)) {
                    assert_eq!(
                        &c.point_encode(),
                        &[0; 56],
                        "base_double_scalarmul_non_secret of libdecaf with a zero scalar"
                    );
                    c = libdecaf::Point::base_precomputed_scalarmul(&s.c);
                }
                let result = PointPair::new(rust, c);
                // libdecaf needs `point_eq` for this comparison.
                for expected in [result, r] {
                    let is_equal = Point::base_double_scalarmul_eq_non_secret(
                        &s.rust,
                        &p.rust,
                        &t.rust,
                        &expected.rust,
                    );
                    assert_eq!(
                        is_equal,
                        c.point_eq(&expected.c),
                        "base_double_scalarmul_eq_non_secret"
                    );
                }
                (result, "base_double_scalarmul_non_secret")
            }
            12 => {
                assert_eq!(
                    bool::from(p.rust.point_eq(&q.rust)),
                    p.c.point_eq(&q.c),
                    "point_eq"
                );
                continue;
            }
            13 => (p.point_debugging_torque(), "point_debugging_torque"),
            14 => (
                p.point_debugging_pscale(&input.field_bytes()),
                "point_debugging_pscale",
            ),
            _ => {
                let pick_b = more_operands & 0x40 != 0;
                let pair = PointPair::new(
                    Point::point_cond_sel(&p.rust, &q.rust, u8::from(pick_b).into()),
                    libdecaf::Point::point_cond_sel(&p.c, &q.c, pick_b),
                );
                (pair, "point_cond_sel")
            }
        };
        result.check(operation);
        points[target] = result;
    }
});
