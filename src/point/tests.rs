extern crate alloc;

mod vectors;
mod wycheproof;

use alloc::{format, vec, vec::Vec};
use core::array;

use hex_literal::hex;
use num_bigint::BigUint;
use proptest::prelude::*;
use subtle::Choice;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use super::decaf_x448_avx2;
use super::{
    Backend, DECAF_X448_BASE_POINT, EddsaPoint, ExtendedT, Identity, Niels, PNiels, Point,
    Precomputed, TWISTED_D, WNAF_SPLIT_BITS, XCoordinate, XPrivateKey, constant_time_insert,
    constant_time_lookup, decaf_ed448_convert_public_key_to_x448, decaf_x448,
    decaf_x448_derive_public_key, decaf_x448_generate_key, decaf_x448_portable, gf_batch_invert,
    tables,
};
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use crate::field::avx2::Avx2;
use crate::{
    field::{FieldElement, SER_BYTES},
    scalar::{SCALAR_SER_BYTES, Scalar, Word, lattice},
};

fn scalar() -> impl Strategy<Value = Scalar> {
    prop_oneof![
        8 => prop::collection::vec(any::<u8>(), SCALAR_SER_BYTES).prop_map(|v| Scalar::decode_long(&v)),
        1 => (0u64..40).prop_map(Scalar::set_unsigned),
        1 => (0u64..40).prop_map(|w| Scalar::ZERO.sub(&Scalar::set_unsigned(w))),
    ]
}

fn point() -> impl Strategy<Value = Point> {
    scalar().prop_map(|s| Point::BASE.point_scalarmul(&s))
}

/// Returns `p` as `((y - x) / 2, (y + x) / 2, d * x * y)`, for `p` with `z = 1`.
fn halved_niels(p: &Point) -> Niels {
    let half = FieldElement::ONE.add(&FieldElement::ONE).invert();
    Niels {
        a: p.y.sub(&p.x).mul(&half),
        b: p.y.add(&p.x).mul(&half),
        c: p.t.mulw::<{ TWISTED_D }>(),
    }
}

/// Returns `p` with `z = 1`.
fn affine(p: &Point) -> Point {
    Point::point_decode(&p.point_encode(), Identity::Allow).unwrap()
}

fn x448(u: &[u8; 56], scalar: &[u8; 56]) -> Option<[u8; 56]> {
    let coordinate: Option<XCoordinate> =
        decaf_x448(&XCoordinate(*u), &XPrivateKey(*scalar)).into();
    coordinate.map(|coordinate| coordinate.0)
}

fn x448_on(backend: Backend, u: &[u8; 56], scalar: &[u8; 56]) -> Option<[u8; 56]> {
    let (u, scalar) = (XCoordinate(*u), XPrivateKey(*scalar));
    let coordinate: Option<XCoordinate> = match backend {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Avx2(avx2) => decaf_x448_avx2(&u, &scalar, avx2),
        Backend::Portable => decaf_x448_portable(&u, &scalar),
    }
    .into();
    coordinate.map(|coordinate| coordinate.0)
}

fn backends() -> impl Iterator<Item = Backend> {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    let avx2 = Avx2::detect().map(Backend::Avx2);
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    let avx2 = None;
    [Backend::Portable].into_iter().chain(avx2)
}

fn x448_public_key(scalar: &[u8; 56]) -> [u8; 56] {
    decaf_x448_derive_public_key(&XPrivateKey(*scalar)).0
}

fn allow_identity() -> Identity {
    Identity::Allow
}

const TABLE_SIZE: usize = 16;
const LIMB_MASK: u64 = (1 << 56) - 1;

fn setup_element(tag: u64) -> FieldElement {
    FieldElement::literal(array::from_fn(|limb| {
        LIMB_MASK ^ ((tag << 8) | (limb as u64 + 1))
    }))
}

fn setup_point(entry: u64) -> Point {
    Point {
        x: setup_element(4 * entry + 1),
        y: setup_element(4 * entry + 2),
        z: setup_element(4 * entry + 3),
        t: setup_element(4 * entry + 4),
    }
}

fn setup_pniels(entry: u64) -> PNiels {
    let p = setup_point(entry);
    PNiels {
        a: p.x,
        b: p.y,
        c: p.z,
        z: p.t,
    }
}

fn setup_niels(entry: u64) -> Niels {
    let p = setup_point(entry);
    Niels {
        a: p.x,
        b: p.y,
        c: p.z,
    }
}

fn point_bytes(p: &Point) -> [[u8; SER_BYTES]; 4] {
    [p.x, p.y, p.z, p.t].map(|element| element.serialize())
}

fn pniels_bytes(pn: &PNiels) -> [[u8; SER_BYTES]; 4] {
    [pn.a, pn.b, pn.c, pn.z].map(|element| element.serialize())
}

fn niels_bytes(n: &Niels) -> [[u8; SER_BYTES]; 3] {
    [n.a, n.b, n.c].map(|element| element.serialize())
}

fn indices_past_the_table() -> [Word; 4] {
    let size = TABLE_SIZE as Word;
    [size, size + 1, 1 << (Word::BITS - 1), Word::MAX]
}

#[test]
fn lookup_returns_the_entry_at_each_index() {
    let points: [Point; TABLE_SIZE] = array::from_fn(|i| setup_point(i as u64));
    let pniels: [PNiels; TABLE_SIZE] = array::from_fn(|i| setup_pniels(i as u64));
    let niels: [Niels; TABLE_SIZE] = array::from_fn(|i| setup_niels(i as u64));
    for i in 0..TABLE_SIZE {
        let idx = i as Word;
        assert_eq!(
            point_bytes(&constant_time_lookup(&points, idx)),
            point_bytes(&points[i])
        );
        assert_eq!(
            pniels_bytes(&constant_time_lookup(&pniels, idx)),
            pniels_bytes(&pniels[i])
        );
        assert_eq!(
            niels_bytes(&constant_time_lookup(&niels, idx)),
            niels_bytes(&niels[i])
        );
    }
}

#[test]
fn lookup_returns_the_zero_entry_past_the_table() {
    let points: [Point; TABLE_SIZE] = array::from_fn(|i| setup_point(i as u64));
    let pniels: [PNiels; TABLE_SIZE] = array::from_fn(|i| setup_pniels(i as u64));
    let niels: [Niels; TABLE_SIZE] = array::from_fn(|i| setup_niels(i as u64));
    for idx in indices_past_the_table() {
        assert_eq!(
            point_bytes(&constant_time_lookup(&points, idx)),
            [[0; SER_BYTES]; 4]
        );
        assert_eq!(
            pniels_bytes(&constant_time_lookup(&pniels, idx)),
            [[0; SER_BYTES]; 4]
        );
        assert_eq!(
            niels_bytes(&constant_time_lookup(&niels, idx)),
            [[0; SER_BYTES]; 3]
        );
    }
}

#[test]
fn insert_writes_only_the_entry_at_each_index() {
    let points: [Point; TABLE_SIZE] = array::from_fn(|i| setup_point(i as u64));
    let elem = setup_point(TABLE_SIZE as u64);
    for i in 0..TABLE_SIZE {
        let mut table = points;
        constant_time_insert(&mut table, &elem, i as Word);
        for (j, (entry, original)) in table.iter().zip(&points).enumerate() {
            let expected = if j == i { &elem } else { original };
            assert_eq!(point_bytes(entry), point_bytes(expected));
        }
    }
}

#[test]
fn insert_writes_nothing_past_the_table() {
    let points: [Point; TABLE_SIZE] = array::from_fn(|i| setup_point(i as u64));
    let elem = setup_point(TABLE_SIZE as u64);
    for idx in indices_past_the_table() {
        let mut table = points;
        constant_time_insert(&mut table, &elem, idx);
        for (entry, original) in table.iter().zip(&points) {
            assert_eq!(point_bytes(entry), point_bytes(original));
        }
    }
}

fn power_of_two(bit: usize) -> Scalar {
    let mut limbs = [0; 7];
    limbs[bit / 64] = 1 << (bit % 64);
    Scalar::literal(limbs)
}

fn edge_scalars() -> [Scalar; 16] {
    let one = Scalar::ONE;
    [
        Scalar::ZERO,
        one,
        one.add(&one),
        Scalar::ZERO.sub(&one),
        Scalar::ZERO.sub(&one).sub(&one),
        one.halve(),
        power_of_two(222),
        power_of_two(223).sub(&one),
        power_of_two(223),
        power_of_two(223).add(&one),
        power_of_two(224).sub(&one),
        power_of_two(224),
        power_of_two(225).sub(&one),
        power_of_two(225),
        power_of_two(225).add(&one),
        power_of_two(445),
    ]
}

fn sums_to(a: &Scalar, p: &Point, b: &Scalar, sum: &Point) -> bool {
    let halved = Point::base_double_scalarmul_eq_non_secret(a, p, b, sum);
    let full = Point::eq_with_split_non_secret(a, p, b, sum, None);
    assert_eq!(halved, full);
    halved
}

fn double_and_add(p: &Point, scalar: &[u8; 56]) -> Point {
    let mut multiple = Point::IDENTITY;
    for byte in scalar.iter().rev() {
        for bit in (0..8).rev() {
            multiple = multiple.point_double();
            if (byte >> bit) & 1 == 1 {
                multiple = multiple.point_add(p);
            }
        }
    }
    multiple
}

fn setup_point_outside_the_subgroup() -> Point {
    let x = FieldElement::deserialize(&hex!(
        "bcc5cd604132faa935fdb2cc83405d84486141de9732d40f3f5b9677"
        "a86440838442e92705597384f1dfbf4f2defd60e7ff6cc4f95e31ea1"
    ))
    .unwrap();
    let mut y = [0; 56];
    y[0] = 5;
    let y = FieldElement::deserialize(&y).unwrap();
    Point {
        x,
        y,
        z: FieldElement::ONE,
        t: x.mul(&y),
    }
}

fn is_in_the_subgroup_of_order_two_l(p: &Point) -> bool {
    let mut order = Scalar::ZERO.sub(&Scalar::ONE).encode();
    order[0] += 1;
    let multiple = double_and_add(p, &order);
    bool::from(multiple.point_valid() & multiple.point_eq(&Point::IDENTITY))
}

#[test]
fn the_decoders_return_only_points_of_the_subgroup_of_order_two_l() {
    let outside = setup_point_outside_the_subgroup();
    assert!(bool::from(outside.point_valid()));
    assert!(!is_in_the_subgroup_of_order_two_l(&outside));

    let (mut edwards, mut decaf) = (0, 0);
    for low_byte in 2..=200 {
        for sign in [0, 0x80] {
            let mut encoded = [0; 57];
            encoded[0] = low_byte;
            encoded[56] = sign;
            let decoded = Point::point_decode_like_eddsa_and_mul_by_ratio(&EddsaPoint(encoded));
            if let Some(p) = Option::<Point>::from(decoded) {
                assert!(is_in_the_subgroup_of_order_two_l(&p), "{low_byte} {sign}");
                edwards += 1;
            }
        }
        let mut encoded = [0; 56];
        encoded[0] = low_byte;
        if let Some(p) = Option::<Point>::from(Point::point_decode(&encoded, Identity::Allow)) {
            assert!(is_in_the_subgroup_of_order_two_l(&p), "{low_byte}");
            decaf += 1;
        }
    }
    assert!(edwards > 100 && decaf > 30, "{edwards} {decaf}");
}

fn setup_bases() -> [Point; 2] {
    let seven = Point::point_decode(&vectors::MULTIPLES[7], Identity::Reject).unwrap();
    [Point::BASE, seven]
}

#[test]
fn base_is_the_decoding_of_the_generator() {
    let base = Point::point_decode(&vectors::MULTIPLES[1], Identity::Reject).unwrap();
    assert!(bool::from(Point::BASE.point_valid()));
    assert!(bool::from(base.point_eq(&Point::BASE)));
    assert_eq!(Point::BASE.point_encode(), vectors::MULTIPLES[1]);
}

#[test]
fn additions_give_the_multiples_of_the_generator() {
    let mut multiple = Point::IDENTITY;
    for expected in vectors::MULTIPLES {
        assert!(bool::from(multiple.point_valid()));
        assert_eq!(multiple.point_encode(), expected);
        multiple = multiple.point_add(&Point::BASE);
    }
}

#[test]
fn scalarmul_gives_the_multiples_of_the_generator() {
    for (k, expected) in (0u64..).zip(vectors::MULTIPLES) {
        let multiple = Point::BASE.point_scalarmul(&Scalar::set_unsigned(k));
        assert!(bool::from(multiple.point_valid()));
        assert_eq!(multiple.point_encode(), expected);
    }
}

#[test]
fn scalarmul_matches_double_and_add_on_edge_scalars() {
    for p in setup_bases() {
        for a in edge_scalars() {
            let expected = double_and_add(&p, &a.encode()).point_encode();
            assert_eq!(p.point_scalarmul(&a).point_encode(), expected);
        }
    }
}

#[test]
fn precomputed_scalarmul_matches_double_and_add_on_edge_scalars() {
    let [base, seven] = setup_bases();
    for (p, table) in [
        (base, Precomputed::BASE),
        (seven, Point::precompute(&seven)),
    ] {
        for a in edge_scalars() {
            let expected = double_and_add(&p, &a.encode()).point_encode();
            assert_eq!(
                Point::precomputed_scalarmul(&table, &a).point_encode(),
                expected
            );
        }
    }
}

#[test]
fn decode_accepts_the_multiples_of_the_generator() {
    for encoding in vectors::MULTIPLES {
        let multiple = Point::point_decode(&encoding, allow_identity()).unwrap();
        assert!(bool::from(multiple.point_valid()));
        assert_eq!(multiple.point_encode(), encoding);
    }
}

#[test]
fn decode_rejects_the_invalid_encodings() {
    for encoding in vectors::INVALID {
        assert!(bool::from(
            Point::point_decode(&encoding, allow_identity()).is_none()
        ));
    }
}

#[test]
fn decode_rejects_the_identity_on_request() {
    let rejected = Point::point_decode(&vectors::MULTIPLES[0], Identity::Reject);
    assert!(bool::from(rejected.is_none()));
    let identity = Point::point_decode(&vectors::MULTIPLES[0], Identity::Allow).unwrap();
    assert!(bool::from(identity.point_eq(&Point::IDENTITY)));
}

#[test]
fn valid_rejects_coordinates_off_the_curve() {
    let zero = FieldElement::ZERO;
    let all_zero = Point {
        x: zero,
        y: zero,
        z: zero,
        t: zero,
    };
    assert!(!bool::from(all_zero.point_valid()));
    let wrong_t = Point {
        t: FieldElement::ONE,
        ..Point::BASE
    };
    assert!(!bool::from(wrong_t.point_valid()));
    let off_curve = Point {
        y: FieldElement::ONE,
        t: Point::BASE.x,
        ..Point::BASE
    };
    assert!(!bool::from(off_curve.point_valid()));
}

#[test]
fn the_group_order_times_the_generator_is_the_identity() {
    let order_minus_one = Scalar::ZERO.sub(&Scalar::ONE);
    let last = Point::BASE.point_scalarmul(&order_minus_one);
    assert!(bool::from(last.point_eq(&Point::BASE.point_negate())));
    assert!(bool::from(
        last.point_add(&Point::BASE).point_eq(&Point::IDENTITY)
    ));
}

#[test]
fn precompute_gives_the_comb_tables_of_libdecaf() {
    let table = Point::precompute(&Point::BASE);
    for (computed, stored) in table.table.iter().zip(Precomputed::BASE.table) {
        assert_eq!(computed.a.serialize(), stored.a.serialize());
        assert_eq!(computed.b.serialize(), stored.b.serialize());
        assert_eq!(computed.c.serialize(), stored.c.serialize());
    }
}

#[test]
fn precomputed_scalarmul_gives_the_multiples_of_the_generator() {
    for (k, expected) in (0u64..).zip(vectors::MULTIPLES) {
        let multiple = Point::precomputed_scalarmul(&Precomputed::BASE, &Scalar::set_unsigned(k));
        assert!(bool::from(multiple.point_valid()));
        assert_eq!(multiple.point_encode(), expected);
    }
}

#[test]
fn direct_scalarmul_replaces_an_invalid_base_by_the_generator() {
    let three = Scalar::set_unsigned(3);
    let scaled = Point::direct_scalarmul(&vectors::MULTIPLES[2], &three, allow_identity());
    assert_eq!(scaled.unwrap(), vectors::MULTIPLES[6]);
    let scaled = Point::direct_scalarmul(&vectors::INVALID[0], &three, allow_identity());
    assert!(bool::from(scaled.is_none()));
}

/// The encoding of the base point of RFC 8032, section 5.2, `CompressedEdwardsY::GENERATOR` of
/// RustCrypto's `ed448-goldilocks`.
const EDDSA_BASE: [u8; 57] = hex!(
    "14fa30f25b790898adc8d74e2c13bdfdc4397ce61cffd33ad7c2a0051e9c"
    "78874098a36c7373ea4b62c7c9563720768824bcb66e71463f6900"
);

#[test]
fn eddsa_encoding_of_a_quarter_of_the_generator_is_the_base_point_of_rfc_8032() {
    let quarter = Scalar::ONE.halve().halve();
    let p = Point::precomputed_scalarmul(&Precomputed::BASE, &quarter);
    assert_eq!(p.point_mul_by_ratio_and_encode_like_eddsa().0, EDDSA_BASE);
}

#[test]
fn eddsa_decoding_of_the_base_point_of_rfc_8032_is_the_generator() {
    let p = Point::point_decode_like_eddsa_and_mul_by_ratio(&EddsaPoint(EDDSA_BASE)).unwrap();
    assert!(bool::from(p.point_valid()));
    assert!(bool::from(p.point_eq(&Point::BASE)));
}

#[test]
fn eddsa_decoding_rejects_the_points_with_x_of_zero() {
    let mut identity = [0; 57];
    identity[0] = 1;
    assert_eq!(
        Point::IDENTITY.point_mul_by_ratio_and_encode_like_eddsa().0,
        identity
    );
    assert!(!bool::from(
        Point::point_decode_like_eddsa_and_mul_by_ratio(&EddsaPoint(identity)).is_some()
    ));

    let mut order_two = [0xff; 57];
    order_two[0] = 0xfe;
    order_two[28] = 0xfe;
    order_two[56] = 0;
    assert!(!bool::from(
        Point::point_decode_like_eddsa_and_mul_by_ratio(&EddsaPoint(order_two)).is_some()
    ));
}

#[test]
fn eddsa_decoding_rejects_bad_encodings() {
    let decode = |enc: &[u8; 57]| {
        bool::from(Point::point_decode_like_eddsa_and_mul_by_ratio(&EddsaPoint(*enc)).is_some())
    };
    for bit in 0..7 {
        let mut high_bits = EDDSA_BASE;
        high_bits[56] |= 1 << bit;
        assert!(!decode(&high_bits), "bit {bit}");
    }
    let mut modulus = [0xff; 57];
    (modulus[28], modulus[56]) = (0xfe, 0);
    assert!(decode(&[0; 57]));
    assert!(!decode(&modulus));
    let mut off_curve = EDDSA_BASE;
    off_curve[0] ^= 1;
    let mut rejected = 0;
    for byte in 0..=255 {
        off_curve[1] = byte;
        rejected += u32::from(!decode(&off_curve));
    }
    assert!(rejected > 64 && rejected < 192);
}

#[test]
fn eddsa_decoding_rejects_a_y_coordinate_of_the_modulus_or_more() {
    let decode = |enc: &[u8; 57]| {
        bool::from(Point::point_decode_like_eddsa_and_mul_by_ratio(&EddsaPoint(*enc)).is_some())
    };
    let mut rejected = 0;
    for low_byte in 1..=120 {
        for sign in [0, 0x80] {
            let mut canonical = [0; 57];
            (canonical[0], canonical[56]) = (low_byte, sign);
            let mut plus_modulus = [0xff; 57];
            plus_modulus[..28].fill(0);
            (plus_modulus[0], plus_modulus[56]) = (low_byte - 1, sign);
            let reduced = FieldElement::deserialize_reduce(plus_modulus.first_chunk().unwrap());
            assert_eq!(reduced.serialize()[..], canonical[..56]);
            if decode(&canonical) {
                assert!(!decode(&plus_modulus), "{low_byte} {sign}");
                rejected += 1;
            }
        }
    }
    assert!(rejected > 50, "{rejected}");
}

#[test]
fn eddsa_decoding_returns_only_points_of_the_prime_order_subgroup() {
    let mut order = Scalar::ZERO.sub(&Scalar::ONE).encode();
    order[0] += 1;
    let is_identity =
        |p: &Point| bool::from(p.point_valid() & p.x.eq(&FieldElement::ZERO) & p.y.eq(&p.z));
    let decode = |y: [u8; 56], sign: u8| {
        let mut encoded = [0; 57];
        encoded[..56].copy_from_slice(&y);
        encoded[56] = sign;
        Option::<Point>::from(Point::point_decode_like_eddsa_and_mul_by_ratio(
            &EddsaPoint(encoded),
        ))
    };
    let small = |low_byte: u8| array::from_fn(|i| if i == 0 { low_byte } else { 0 });
    let minus = |low_byte: u8| {
        FieldElement::ZERO
            .sub(&FieldElement::deserialize_reduce(&small(low_byte)))
            .serialize()
    };

    let mut decoded = 0;
    for y in (2..=40).map(small).chain([minus(2), minus(3)]) {
        for sign in [0, 0x80] {
            let Some(p) = decode(y, sign) else { continue };
            decoded += 1;
            assert!(!is_identity(&p));
            assert!(is_identity(&double_and_add(&p, &order)), "{y:02x?} {sign}");
        }
    }
    assert!(decoded > 20, "{decoded}");

    for sign in [0, 0x80] {
        let order_four = decode(small(0), sign).unwrap();
        assert!(is_identity(&order_four));
    }
}

#[test]
fn the_debug_output_of_a_private_key_does_not_depend_on_its_value() {
    assert_eq!(
        format!("{:?}", XPrivateKey([0x42; 56])),
        format!("{:?}", XPrivateKey([0; 56]))
    );
}

#[test]
fn x448_matches_the_vectors_of_rfc_7748() {
    let cases = [
        (
            hex!(
                "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121"
                "700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3"
            ),
            hex!(
                "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9"
                "814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086"
            ),
            hex!(
                "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f"
                "e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f"
            ),
        ),
        (
            hex!(
                "203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c5"
                "38345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f"
            ),
            hex!(
                "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b"
                "165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db"
            ),
            hex!(
                "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7"
                "ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d"
            ),
        ),
    ];
    for (scalar, u, expected) in cases {
        for backend in backends() {
            assert_eq!(
                x448_on(backend, &u, &scalar).unwrap(),
                expected,
                "{backend:?}"
            );
        }
    }
}

#[test]
fn x448_iterates_as_in_rfc_7748() {
    for backend in backends() {
        let mut k = DECAF_X448_BASE_POINT.0;
        let mut u = DECAF_X448_BASE_POINT.0;
        for i in 1..=1000 {
            let out = x448_on(backend, &u, &k).unwrap();
            u = k;
            k = out;
            if i == 1 {
                assert_eq!(
                    k,
                    hex!(
                        "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a"
                        "4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113"
                    ),
                    "{backend:?}"
                );
            }
        }
        assert_eq!(
            k,
            hex!(
                "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4"
                "af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38"
            ),
            "{backend:?}"
        );
    }
}

#[test]
fn x448_key_agreement_matches_rfc_7748() {
    let a = hex!(
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d"
        "d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b"
    );
    let a_public = hex!(
        "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c"
        "22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0"
    );
    let b = hex!(
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d"
        "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d"
    );
    let b_public = hex!(
        "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430"
        "27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"
    );
    let shared = hex!(
        "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b"
        "b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d"
    );
    assert_eq!(x448_public_key(&a), a_public);
    assert_eq!(decaf_x448_generate_key(&XPrivateKey(b)).0, b_public);
    for backend in backends() {
        let base = DECAF_X448_BASE_POINT.0;
        assert_eq!(
            x448_on(backend, &base, &a).unwrap(),
            a_public,
            "{backend:?}"
        );
        assert_eq!(
            x448_on(backend, &b_public, &a).unwrap(),
            shared,
            "{backend:?}"
        );
        assert_eq!(
            x448_on(backend, &a_public, &b).unwrap(),
            shared,
            "{backend:?}"
        );
    }
}

#[test]
fn x448_reports_a_zero_output() {
    let scalar = [0x42; 56];
    for low_order in [[0; 56], DECAF_X448_BASE_POINT.0.map(|b| b / 5)] {
        for backend in backends() {
            assert!(
                x448_on(backend, &low_order, &scalar).is_none(),
                "{backend:?}"
            );
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn edge_coordinates() -> [[u8; 56]; 13] {
    let minus_one = FieldElement::ZERO.sub(&FieldElement::ONE);
    let two = FieldElement::ONE.add(&FieldElement::ONE);
    [
        [0; 56],
        FieldElement::ONE.serialize(),
        two.serialize(),
        minus_one.sub(&FieldElement::ONE).serialize(),
        minus_one.serialize(),
        array::from_fn(|i| if i == 28 { 0xfe } else { 0xff }),
        array::from_fn(|i| if i < 28 { 0 } else { 0xff }),
        array::from_fn(|i| if i < 28 { 0xff } else { 0 }),
        array::from_fn(|i| u8::from(i == 28)),
        DECAF_X448_BASE_POINT.0,
        [0x55; 56],
        [0xaa; 56],
        [0xff; 56],
    ]
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn edge_private_keys() -> [[u8; 56]; 7] {
    let (mut low, mut high) = ([0; 56], [0; 56]);
    low[0] = 0xff;
    high[55] = 0xff;
    let mut both = low;
    both[55] = 0xff;
    [[0; 56], low, high, both, [0x55; 56], [0xaa; 56], [0xff; 56]]
}

#[test]
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn x448_avx2_matches_the_portable_ladder_on_edge_inputs() {
    let avx2 = Backend::Avx2(Avx2::detect().unwrap());
    for u in edge_coordinates() {
        for scalar in edge_private_keys() {
            let expected = x448_on(Backend::Portable, &u, &scalar);
            assert_eq!(x448_on(avx2, &u, &scalar), expected, "{u:?} {scalar:?}");
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn x448_avx2_matches_the_portable_ladder(u in any::<[u8; 56]>(), scalar in any::<[u8; 56]>()) {
        let avx2 = Backend::Avx2(Avx2::detect().unwrap());
        prop_assert_eq!(x448_on(avx2, &u, &scalar), x448_on(Backend::Portable, &u, &scalar));
    }
}

#[test]
fn x448_matches_double_and_add_on_edge_scalars() {
    let order = BigUint::from_bytes_le(&Scalar::ZERO.sub(&Scalar::ONE).encode()) + 1u8;
    let four_order = order << 2u32;
    let [below, at, above] = [&four_order - 4u8, four_order.clone(), &four_order + 4u8].map(|k| {
        let mut bytes = [0; 56];
        let encoded = k.to_bytes_le();
        bytes[..encoded.len()].copy_from_slice(&encoded);
        bytes
    });
    let scalars = [
        [0x00; 56], [0xff; 56], [0x55; 56], [0xaa; 56], below, at, above,
    ];
    for p in setup_bases() {
        let u = p.point_mul_by_ratio_and_encode_like_x448().0;
        for scalar in &scalars {
            let mut clamped = *scalar;
            clamped[0] &= 0xfc;
            clamped[55] |= 0x80;
            let expected = double_and_add(&p, &clamped).point_mul_by_ratio_and_encode_like_x448();
            assert_eq!(x448(&u, scalar).unwrap_or([0; 56]), expected.0);
        }
    }
}

#[test]
fn precompute_wnafs_gives_the_table_of_libdecaf() {
    let table = Point::precompute_wnafs(&Point::BASE);
    for (computed, stored) in table.iter().zip(tables::PRECOMPUTED_WNAF) {
        assert_eq!(computed.a.serialize(), stored.a.serialize());
        assert_eq!(computed.b.serialize(), stored.b.serialize());
        assert_eq!(computed.c.serialize(), stored.c.serialize());
    }
}

#[test]
fn base_double_scalarmul_non_secret_handles_zero_scalars() {
    let p = Point::BASE.point_double();
    let (zero, five) = (Scalar::ZERO, Scalar::set_unsigned(5));
    let multiply = |a: &Scalar, b: &Scalar| Point::base_double_scalarmul_non_secret(a, &p, b);
    assert_eq!(multiply(&zero, &zero).point_encode(), vectors::MULTIPLES[0]);
    assert_eq!(multiply(&five, &zero).point_encode(), vectors::MULTIPLES[5]);
    assert_eq!(
        multiply(&zero, &five).point_encode(),
        vectors::MULTIPLES[10]
    );
    assert_eq!(
        multiply(&five, &five).point_encode(),
        vectors::MULTIPLES[15]
    );
}

#[test]
fn the_split_table_holds_the_odd_multiples_of_the_generator_doubled_225_times() {
    assert_eq!(WNAF_SPLIT_BITS, 225);
    let mut shifted = Point::BASE;
    for _ in 0..WNAF_SPLIT_BITS {
        shifted = shifted.point_double();
    }
    let table = Point::precompute_wnafs(&shifted);
    for (computed, stored) in table.iter().zip(tables::PRECOMPUTED_WNAF_225) {
        assert_eq!(computed.a.serialize(), stored.a.serialize());
        assert_eq!(computed.b.serialize(), stored.b.serialize());
        assert_eq!(computed.c.serialize(), stored.c.serialize());
    }
}

#[test]
fn base_double_scalarmul_eq_non_secret_agrees_with_the_full_size_scalars_at_the_edges() {
    let p = Point::BASE.point_scalarmul(&Scalar::set_unsigned(7));
    for a in &edge_scalars() {
        for b in &edge_scalars() {
            let sum = Point::base_double_scalarmul_non_secret(a, &p, b);
            let (a_bytes, b_bytes) = (a.encode(), b.encode());
            assert!(sums_to(a, &p, b, &sum), "{a_bytes:02x?} {b_bytes:02x?}");
            assert!(sums_to(a, &p, b, &sum.point_debugging_torque()));
            assert!(
                !sums_to(a, &p, b, &sum.point_add(&Point::BASE)),
                "{a_bytes:02x?} {b_bytes:02x?}"
            );
            assert!(
                !sums_to(a, &p, b, &sum.point_sub(&p)),
                "{a_bytes:02x?} {b_bytes:02x?}"
            );
        }
    }
}

fn setup_structured_second_scalars() -> Vec<Scalar> {
    let (one, three) = (Scalar::ONE, Scalar::set_unsigned(3));
    let large = power_of_two(223).sub(&one);
    let fractions = [
        (one, large),
        (large, one),
        (large.sub(&three), large),
        (power_of_two(222).add(&one), large),
        (power_of_two(112), power_of_two(223).sub(&three)),
        (one, three),
        (three, Scalar::set_unsigned(5)),
        (power_of_two(223), large.sub(&three)),
    ];
    let mut scalars = vec![
        Scalar::ZERO,
        one,
        Scalar::ZERO.sub(&one),
        power_of_two(445),
        one.halve(),
    ];
    for (numerator, denominator) in fractions {
        let k = numerator.mul(&denominator.invert().unwrap());
        scalars.extend([k, Scalar::ZERO.sub(&k)]);
    }
    scalars
}

#[test]
fn base_double_scalarmul_eq_non_secret_agrees_with_the_full_size_scalars_on_structured_scalars() {
    let one = Scalar::ONE;
    let points = [
        Point::BASE.point_scalarmul(&Scalar::set_unsigned(7)),
        Point::BASE
            .point_scalarmul(&Scalar::set_unsigned(12_345))
            .point_debugging_torque(),
        Point::IDENTITY,
    ];
    let targets = [
        one,
        power_of_two(224),
        power_of_two(225).sub(&one),
        power_of_two(225),
        power_of_two(225).add(&one),
        power_of_two(445),
        Scalar::ZERO.sub(&power_of_two(225)),
    ];
    let mut signs = [0; 4];
    for (i, b) in setup_structured_second_scalars().iter().enumerate() {
        let (c0, c1) = lattice::split_non_secret(b).unwrap();
        signs[usize::from(c0.is_negative) + 2 * usize::from(c1.is_negative)] += 1;
        let inverse = c1.abs.invert().unwrap();
        let p = &points[i % points.len()];
        let firsts = [
            Scalar::ZERO,
            targets[i % targets.len()].mul(&inverse),
            Scalar::ZERO.sub(&targets[(i + 3) % targets.len()].mul(&inverse)),
        ];
        for a in &firsts {
            let sum = Point::base_double_scalarmul_non_secret(a, p, b);
            assert!(sums_to(a, p, b, &sum), "{i}");
            assert!(!sums_to(a, p, b, &sum.point_add(&Point::BASE)), "{i}");
            assert!(!sums_to(&a.add(&one), p, b, &sum), "{i}");
        }
    }
    assert!(signs.iter().all(|count| *count > 0), "{signs:?}");
}

#[test]
fn base_double_scalarmul_eq_non_secret_handles_the_identity() {
    let (zero, five) = (Scalar::ZERO, Scalar::set_unsigned(5));
    let identity = Point::IDENTITY;
    let torsion = identity.point_debugging_torque();
    for neutral in [identity, torsion] {
        assert!(sums_to(&zero, &neutral, &zero, &neutral));
        assert!(sums_to(&zero, &Point::BASE, &zero, &neutral));
        assert!(sums_to(&zero, &neutral, &five, &neutral));
        assert!(!sums_to(&five, &neutral, &five, &neutral));
        assert!(!sums_to(&zero, &Point::BASE, &five, &neutral));
        assert!(!sums_to(&zero, &neutral, &zero, &Point::BASE));
    }
    let fifth = Point::BASE.point_scalarmul(&five);
    assert!(sums_to(&five, &identity, &five, &fifth));
    assert!(sums_to(&zero, &Point::BASE, &five, &fifth));
    assert!(sums_to(
        &five,
        &Point::BASE,
        &Scalar::ZERO.sub(&five),
        &torsion
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(192))]

    #[test]
    fn base_double_scalarmul_eq_non_secret_agrees_with_the_full_size_scalars(
        p in point(),
        q in point(),
        a in scalar(),
        b in scalar(),
        factor in any::<[u8; 56]>(),
    ) {
        let sum = Point::base_double_scalarmul_non_secret(&a, &p, &b);
        prop_assert!(sums_to(&a, &p, &b, &sum));
        prop_assert_eq!(sums_to(&a, &p, &b, &q), bool::from(sum.point_eq(&q)));
        prop_assert!(!sums_to(&a, &p, &b, &sum.point_add(&Point::BASE)));
        prop_assert!(!sums_to(&a.add(&Scalar::ONE), &p, &b, &sum));
        prop_assert_eq!(
            sums_to(&a, &p, &b.add(&Scalar::ONE), &sum),
            bool::from(p.point_eq(&Point::IDENTITY))
        );

        let (p, sum) = (p.point_debugging_torque(), sum.point_debugging_pscale(&factor));
        prop_assert!(sums_to(&a, &p, &b, &sum));
        prop_assert!(sums_to(&a, &p, &b, &sum.point_debugging_torque()));
        prop_assert!(!sums_to(&a, &p, &b, &sum.point_negate().point_add(&Point::BASE)));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn encode_and_decode_round_trip(p in point()) {
        let decoded = Point::point_decode(&p.point_encode(), allow_identity());
    let is_valid = decoded.is_some();
    let decoded = decoded.unwrap_or(Point::IDENTITY);
        prop_assert!(bool::from(is_valid));
        prop_assert!(bool::from(decoded.point_eq(&p)));
        prop_assert_eq!(decoded.point_encode(), p.point_encode());
    }

    #[test]
    fn scalarmul_is_linear_in_the_scalar(a in scalar(), b in scalar()) {
        let sum = Point::BASE.point_scalarmul(&a.add(&b));
        let pa = Point::BASE.point_scalarmul(&a);
        let pb = Point::BASE.point_scalarmul(&b);
        prop_assert!(bool::from(pa.point_valid()));
        prop_assert!(bool::from(sum.point_eq(&pa.point_add(&pb))));
        let difference = Point::BASE.point_scalarmul(&a.sub(&b));
        prop_assert!(bool::from(difference.point_eq(&pa.point_sub(&pb))));
    }

    #[test]
    fn scalarmul_composes(a in scalar(), b in scalar()) {
        let product = Point::BASE.point_scalarmul(&a.mul(&b));
        let nested = Point::BASE.point_scalarmul(&a).point_scalarmul(&b);
        prop_assert!(bool::from(nested.point_valid()));
        prop_assert_eq!(nested.point_encode(), product.point_encode());
    }

    #[test]
    fn double_is_an_addition_to_itself(p in point()) {
        let double = p.point_double();
        prop_assert!(bool::from(double.point_valid()));
        prop_assert!(bool::from(double.point_eq(&p.point_add(&p))));
        prop_assert_eq!(double.point_encode(), p.point_add(&p).point_encode());
    }

    #[test]
    fn negate_gives_the_inverse(p in point(), q in point()) {
        let negated = p.point_negate();
        prop_assert!(bool::from(negated.point_valid()));
        prop_assert!(bool::from(p.point_add(&negated).point_eq(&Point::IDENTITY)));
        prop_assert!(bool::from(q.point_sub(&p).point_eq(&q.point_add(&negated))));
    }

    #[test]
    fn niels_forms_add_and_subtract_their_point(p in point(), q in point()) {
        let p = affine(&p);
        let niels = halved_niels(&p);
        prop_assert_eq!(Point::niels_to_pt(&niels).point_encode(), p.point_encode());

        let (mut sum, mut difference) = (q, q);
        sum.add_niels_to_pt(&niels, ExtendedT::Compute);
        difference.sub_niels_from_pt(&niels, ExtendedT::Compute);
        prop_assert!(bool::from(sum.point_valid() & difference.point_valid()));
        prop_assert_eq!(sum.point_encode(), q.point_add(&p).point_encode());
        prop_assert_eq!(difference.point_encode(), q.point_sub(&p).point_encode());

        let mut negated = niels;
        negated.cond_neg_niels(Choice::from(1));
        let mut sum = q;
        sum.add_niels_to_pt(&negated, ExtendedT::Compute);
        prop_assert_eq!(sum.point_encode(), q.point_sub(&p).point_encode());

        let pniels = p.pt_to_pniels();
        prop_assert_eq!(Point::pniels_to_pt(&pniels).point_encode(), p.point_encode());
        let (mut sum, mut difference) = (q, q);
        sum.add_pniels_to_pt(&pniels, ExtendedT::Compute);
        difference.sub_pniels_from_pt(&pniels, ExtendedT::Compute);
        prop_assert!(bool::from(sum.point_valid() & difference.point_valid()));
        prop_assert_eq!(sum.point_encode(), q.point_add(&p).point_encode());
        prop_assert_eq!(difference.point_encode(), q.point_sub(&p).point_encode());
    }

    #[test]
    fn precomputed_scalarmul_matches_the_variable_base(a in scalar()) {
        let fixed = Point::precomputed_scalarmul(&Precomputed::BASE, &a);
        prop_assert!(bool::from(fixed.point_valid()));
        prop_assert_eq!(fixed.point_encode(), Point::BASE.point_scalarmul(&a).point_encode());
    }

    #[test]
    fn precompute_serves_any_point(p in point(), a in scalar()) {
        let table = Point::precompute(&p);
        let fixed = Point::precomputed_scalarmul(&table, &a);
        prop_assert_eq!(fixed.point_encode(), p.point_scalarmul(&a).point_encode());
    }

    #[test]
    fn double_scalarmul_sums_two_products(p in point(), q in point(), a in scalar(), b in scalar()) {
        let sum = p.point_double_scalarmul(&a, &q, &b);
        let expected = p.point_scalarmul(&a).point_add(&q.point_scalarmul(&b));
        prop_assert!(bool::from(sum.point_valid()));
        prop_assert_eq!(sum.point_encode(), expected.point_encode());
    }

    #[test]
    fn dual_scalarmul_gives_both_products(p in point(), a in scalar(), b in scalar()) {
        let (pa, pb) = p.point_dual_scalarmul(&a, &b);
        prop_assert!(bool::from(pa.point_valid() & pb.point_valid()));
        prop_assert_eq!(pa.point_encode(), p.point_scalarmul(&a).point_encode());
        prop_assert_eq!(pb.point_encode(), p.point_scalarmul(&b).point_encode());
    }

    #[test]
    fn torque_and_pscale_keep_the_group_element(p in point(), factor in prop::collection::vec(any::<u8>(), 56)) {
        let mut bytes = [0; 56];
        bytes.copy_from_slice(&factor);
        let torqued = p.point_debugging_torque();
        let scaled = p.point_debugging_pscale(&bytes);
        prop_assert!(bool::from(torqued.point_valid() & scaled.point_valid()));
        prop_assert!(bool::from(torqued.point_eq(&p) & scaled.point_eq(&p)));
        prop_assert_eq!(torqued.point_encode(), p.point_encode());
        prop_assert_eq!(scaled.point_encode(), p.point_encode());
        prop_assert_eq!(p.point_debugging_pscale(&[0; 56]).x.serialize(), p.x.serialize());
    }

    #[test]
    fn batch_invert_inverts_each_element(seeds in prop::collection::vec(1u64..u64::MAX, 2..9)) {
        let input: [FieldElement; 8] = array::from_fn(|i| {
            FieldElement::literal([seeds[i % seeds.len()] >> 8, 1, 0, 0, 0, 0, 0, i as u64])
        });
        let input = &input[..seeds.len()];
        let mut out = [FieldElement::ZERO; 8];
        gf_batch_invert(&mut out[..seeds.len()], input);
        for (inverse, element) in out.iter().zip(input) {
            prop_assert_eq!(inverse.mul(element).serialize(), FieldElement::ONE.serialize());
        }
    }

    #[test]
    fn base_double_scalarmul_non_secret_sums_two_products(p in point(), a in scalar(), b in scalar()) {
        let sum = Point::base_double_scalarmul_non_secret(&a, &p, &b);
        let expected = Point::BASE.point_scalarmul(&a).point_add(&p.point_scalarmul(&b));
        prop_assert!(bool::from(sum.point_valid()));
        prop_assert_eq!(sum.point_encode(), expected.point_encode());
    }

    #[test]
    fn eddsa_encoding_multiplies_by_four(p in point()) {
        prop_assume!(!bool::from(p.point_eq(&Point::IDENTITY)));
        let enc = p.point_mul_by_ratio_and_encode_like_eddsa().0;
        let decoded = Point::point_decode_like_eddsa_and_mul_by_ratio(&EddsaPoint(enc));
    let is_valid = decoded.is_some();
    let decoded = decoded.unwrap_or(Point::IDENTITY);
        prop_assert!(bool::from(is_valid));
        prop_assert!(bool::from(decoded.point_valid()));
        let four = Scalar::set_unsigned(4);
        prop_assert_eq!(decoded.point_encode(), p.point_scalarmul(&four).point_encode());
    }

    #[test]
    fn eddsa_encoding_ignores_torque_and_pscale(p in point(), factor in any::<[u8; 56]>()) {
        let expected = p.point_mul_by_ratio_and_encode_like_eddsa().0;
        let torqued = p.point_debugging_torque();
        let scaled = p.point_debugging_pscale(&factor);
        prop_assert_eq!(torqued.point_mul_by_ratio_and_encode_like_eddsa().0, expected);
        prop_assert_eq!(scaled.point_mul_by_ratio_and_encode_like_eddsa().0, expected);
    }

    #[test]
    fn x448_encoding_ignores_torque_and_pscale(p in point(), factor in any::<[u8; 56]>()) {
        let expected = p.point_mul_by_ratio_and_encode_like_x448().0;
        let torqued = p.point_debugging_torque();
        let scaled = p.point_debugging_pscale(&factor);
        prop_assert_eq!(torqued.point_mul_by_ratio_and_encode_like_x448().0, expected);
        prop_assert_eq!(scaled.point_mul_by_ratio_and_encode_like_x448().0, expected);
    }

    #[test]
    fn x448_public_key_matches_the_ladder(bytes in prop::collection::vec(any::<u8>(), 56)) {
        let mut scalar = [0; 56];
        scalar.copy_from_slice(&bytes);
        let ladder = x448(&DECAF_X448_BASE_POINT.0, &scalar).unwrap();
        prop_assert_eq!(x448_public_key(&scalar), ladder);
    }

    #[test]
    fn x448_agrees_on_a_shared_secret(a in prop::collection::vec(any::<u8>(), 56), b in prop::collection::vec(any::<u8>(), 56)) {
        let (mut ka, mut kb) = ([0; 56], [0; 56]);
        ka.copy_from_slice(&a);
        kb.copy_from_slice(&b);
        let (pa, pb) = (x448_public_key(&ka), x448_public_key(&kb));
        prop_assert_eq!(x448(&pb, &ka).unwrap(), x448(&pa, &kb).unwrap());
    }

    #[test]
    fn converted_eddsa_key_is_the_x448_key_of_the_same_multiple(bytes in prop::collection::vec(any::<u8>(), 56)) {
        let mut scalar = [0; 56];
        scalar.copy_from_slice(&bytes);
        scalar[0] &= 0xfc;
        scalar[55] |= 0x80;
        let quarter = Scalar::decode_long(&scalar).halve().halve();
        let ed = Point::precomputed_scalarmul(&Precomputed::BASE, &quarter)
            .point_mul_by_ratio_and_encode_like_eddsa().0;
        prop_assert_eq!(decaf_ed448_convert_public_key_to_x448(&EddsaPoint(ed)).0, x448_public_key(&scalar));
    }

    #[test]
    fn eq_separates_distinct_elements(a in scalar(), b in scalar()) {
        let pa = Point::BASE.point_scalarmul(&a);
        let pb = Point::BASE.point_scalarmul(&b);
        prop_assert_eq!(bool::from(pa.point_eq(&pb)), bool::from(a.eq(&b)));
    }
}
