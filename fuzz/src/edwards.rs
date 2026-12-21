//! Ed448 points in the encoding of RFC 8032, built to feed both decoders.

use cx448::hazmat::{
    field::FieldElement,
    point::{Point, Precomputed},
    scalar::Scalar,
};

use crate::input::P;

/// The encodings of the four points of low order: the identity, `(0, -1)`, `(1, 0)` and
/// `(-1, 0)`.
pub const LOW_ORDER: [[u8; 57]; 4] = {
    let mut points = [[0; 57]; 4];
    points[0][0] = 1;
    let mut i = 0;
    while i < 56 {
        points[1][i] = P[i];
        i += 1;
    }
    points[1][0] = 0xfe;
    points[3][56] = 0x80;
    points
};

/// The `d` of Ed448, RFC 8032, section 5.2.
const EDWARDS_D: i32 = -39081;

/// Returns the encoding of `scalar` times the generator of Ed448, for a scalar of any size.
pub fn multiple_of_generator(scalar: &[u8]) -> [u8; 57] {
    // The encoding multiplies by four.
    let quarter = Scalar::decode_long(scalar).halve().halve();
    Point::precomputed_scalarmul(&Precomputed::BASE, &quarter)
        .point_mul_by_ratio_and_encode_like_eddsa()
        .0
}

/// Returns the encoding of the point encoded in `enc` plus a point of low order: the identity
/// for `which = 0`, then `(0, -1)`, `(1, 0)` and `(-1, 0)`. Returns none if `enc` has no
/// point.
pub fn add_low_order(enc: &[u8; 57], which: u8) -> Option<[u8; 57]> {
    let mut ser = [0; 56];
    ser.copy_from_slice(&enc[..56]);
    let y: Option<FieldElement> = FieldElement::deserialize(&ser).into();
    let y = y?;
    let is_x_odd = enc[56] == 0x80;
    if enc[56] & 0x7f != 0 {
        return None;
    }

    // x^2 = (1 - y^2) / (1 - d * y^2)
    let y2 = y.sqr();
    let numerator = FieldElement::ONE.sub(&y2);
    let denominator = FieldElement::ONE.sub(&y2.mulw::<EDWARDS_D>());
    let ratio = numerator.mul(&denominator).isr();
    let is_zero = bool::from(numerator.eq(&FieldElement::ZERO));
    if !is_zero && !bool::from(ratio.is_square) {
        return None;
    }
    let x = ratio.root.mul(&numerator);
    if is_zero && is_x_odd {
        return None;
    }
    let x = x.cond_neg(x.lobit() ^ u8::from(is_x_odd).into());

    let negate = |element: &FieldElement| FieldElement::ZERO.sub(element);
    let (x, y) = match which {
        0 => (x, y),
        1 => (negate(&x), negate(&y)),
        2 => (y, negate(&x)),
        _ => (negate(&y), x),
    };
    let mut sum = [0; 57];
    sum[..56].copy_from_slice(&y.serialize());
    sum[56] = x.lobit().unwrap_u8() << 7;
    Some(sum)
}
