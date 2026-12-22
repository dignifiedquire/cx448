//! The typed points and scalars against a big-integer reference sharing no code with the crate.

#![cfg(all(feature = "group", feature = "rand_core"))]
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(clippy::op_ref, reason = "the operators on references are under test")]

use std::sync::LazyLock;

use chacha20::{
    ChaCha8Rng,
    rand_core::{Rng, SeedableRng},
};
use cx448::{
    ByteRepr, DecafPoint, EdwardsPoint, MontgomeryPoint,
    decaf::{CompressedDecaf, DecafScalar},
    edwards::{AffinePoint, CompressedEdwardsY, EdwardsScalar, EdwardsSubgroupPoint},
    ff::{Field, PrimeField},
    group::{Group, GroupEncoding},
};
use num_bigint::BigUint;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

type Coordinates = (BigUint, BigUint);
type Projective = (BigUint, BigUint, BigUint);

static P: LazyLock<BigUint> =
    LazyLock::new(|| (BigUint::from(1u8) << 448u32) - (BigUint::from(1u8) << 224u32) - 1u8);
static L: LazyLock<BigUint> = LazyLock::new(|| {
    (BigUint::from(1u8) << 446u32)
        - "13818066809895115352007386748515426880336692474882178609894547503885"
            .parse::<BigUint>()
            .unwrap()
});
static D: LazyLock<BigUint> = LazyLock::new(|| &*P - 39081u32);
static SQRT_MINUS_D: LazyLock<BigUint> =
    LazyLock::new(|| non_negative(&fsqrt(&big(39081)).unwrap()));
static INVSQRT_MINUS_D: LazyLock<BigUint> = LazyLock::new(|| finv(&SQRT_MINUS_D));

fn big(n: u64) -> BigUint {
    BigUint::from(n)
}

fn fadd(a: &BigUint, b: &BigUint) -> BigUint {
    (a + b) % &*P
}

fn fsub(a: &BigUint, b: &BigUint) -> BigUint {
    ((a % &*P) + &*P - (b % &*P)) % &*P
}

fn fmul(a: &BigUint, b: &BigUint) -> BigUint {
    (a * b) % &*P
}

fn fneg(a: &BigUint) -> BigUint {
    fsub(&big(0), a)
}

fn finv(a: &BigUint) -> BigUint {
    assert!(a % &*P != big(0), "inverse of zero");
    a.modinv(&P).unwrap()
}

fn fsqrt(a: &BigUint) -> Option<BigUint> {
    let root = a.modpow(&((&*P + 1u8) >> 2u32), &P);
    (fmul(&root, &root) == a % &*P).then_some(root)
}

fn non_negative(x: &BigUint) -> BigUint {
    let x = x % &*P;
    if x.bit(0) { fneg(&x) } else { x }
}

fn le<const N: usize>(x: &BigUint) -> [u8; N] {
    let mut out = [0; N];
    let bytes = x.to_bytes_le();
    assert!(bytes.len() <= N, "value does not fit");
    out[..bytes.len()].copy_from_slice(&bytes);
    out
}

fn int(bytes: &[u8]) -> BigUint {
    BigUint::from_bytes_le(bytes)
}

fn identity() -> Coordinates {
    (big(0), big(1))
}

fn generator() -> Coordinates {
    let x = "224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710"
        .parse()
        .unwrap();
    let y = "298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660"
        .parse()
        .unwrap();
    (x, y)
}

fn points_of_low_order() -> [Coordinates; 4] {
    [
        identity(),
        (big(0), &*P - 1u8),
        (big(1), big(0)),
        (&*P - 1u8, big(0)),
    ]
}

fn is_on_curve(a: &Coordinates) -> bool {
    let (xx, yy) = (fmul(&a.0, &a.0), fmul(&a.1, &a.1));
    a.0 < *P && a.1 < *P && fadd(&xx, &yy) == fadd(&big(1), &fmul(&D, &fmul(&xx, &yy)))
}

fn add(a: &Coordinates, b: &Coordinates) -> Coordinates {
    let x1y2 = fmul(&a.0, &b.1);
    let y1x2 = fmul(&a.1, &b.0);
    let y1y2 = fmul(&a.1, &b.1);
    let x1x2 = fmul(&a.0, &b.0);
    let dxxyy = fmul(&D, &fmul(&x1x2, &y1y2));
    let x3 = fmul(&fadd(&x1y2, &y1x2), &finv(&fadd(&big(1), &dxxyy)));
    let y3 = fmul(&fsub(&y1y2, &x1x2), &finv(&fsub(&big(1), &dxxyy)));
    (x3, y3)
}

fn is_sum(a: &Coordinates, b: &Coordinates, sum: &Coordinates) -> bool {
    let x1y2 = fmul(&a.0, &b.1);
    let y1x2 = fmul(&a.1, &b.0);
    let y1y2 = fmul(&a.1, &b.1);
    let x1x2 = fmul(&a.0, &b.0);
    let dxxyy = fmul(&D, &fmul(&x1x2, &y1y2));
    let is_x = fmul(&sum.0, &fadd(&big(1), &dxxyy)) == fadd(&x1y2, &y1x2);
    let is_y = fmul(&sum.1, &fsub(&big(1), &dxxyy)) == fsub(&y1y2, &x1x2);
    is_x && is_y
}

fn negate(a: &Coordinates) -> Coordinates {
    (fneg(&a.0), a.1.clone())
}

fn add_projective(a: &Projective, b: &Projective) -> Projective {
    let z1z2 = fmul(&a.2, &b.2);
    let zz = fmul(&z1z2, &z1z2);
    let x1x2 = fmul(&a.0, &b.0);
    let y1y2 = fmul(&a.1, &b.1);
    let dxxyy = fmul(&D, &fmul(&x1x2, &y1y2));
    let cross = fadd(&fmul(&a.0, &b.1), &fmul(&a.1, &b.0));
    let (f, g) = (fsub(&zz, &dxxyy), fadd(&zz, &dxxyy));
    (
        fmul(&fmul(&z1z2, &f), &cross),
        fmul(&fmul(&z1z2, &g), &fsub(&y1y2, &x1x2)),
        fmul(&f, &g),
    )
}

fn mul(k: &BigUint, a: &Coordinates) -> Coordinates {
    let base = (a.0.clone(), a.1.clone(), big(1));
    let mut multiple = (big(0), big(1), big(1));
    for i in (0..k.bits()).rev() {
        multiple = add_projective(&multiple, &multiple);
        if k.bit(i) {
            multiple = add_projective(&multiple, &base);
        }
    }
    let z_inverse = finv(&multiple.2);
    (fmul(&multiple.0, &z_inverse), fmul(&multiple.1, &z_inverse))
}

fn is_in_subgroup(a: &Coordinates) -> bool {
    mul(&L, a) == identity()
}

fn decode_as_rfc_8032(bytes: &[u8; 57]) -> Option<Coordinates> {
    let is_negative = bytes[56] >> 7 == 1;
    let mut cleared = *bytes;
    cleared[56] &= 0x7f;
    let y = int(&cleared);
    if y >= *P {
        return None;
    }
    let yy = fmul(&y, &y);
    let u = fsub(&yy, &big(1));
    let v = fsub(&fmul(&D, &yy), &big(1));
    let x = fsqrt(&fmul(&u, &finv(&v)))?;
    if x == big(0) && is_negative {
        return None;
    }
    let x = if x.bit(0) == is_negative { x } else { fneg(&x) };
    Some((x, y))
}

fn encode_as_rfc_8032(a: &Coordinates) -> [u8; 57] {
    let mut out: [u8; 57] = le(&a.1);
    out[56] |= u8::from(a.0.bit(0)) << 7;
    out
}

fn montgomery_u(a: &Coordinates) -> BigUint {
    if a.0 == big(0) {
        return big(0);
    }
    let yy = fmul(&a.1, &a.1);
    let xx = fmul(&a.0, &a.0);
    fmul(&yy, &finv(&xx))
}

fn ladder_of_rfc_7748(k: &BigUint, u: &BigUint) -> BigUint {
    let a24 = big(39081);
    let x1 = u % &*P;
    let (mut x2, mut z2, mut x3, mut z3) = (big(1), big(0), x1.clone(), big(1));
    let mut is_swapped = false;
    for t in (0..448).rev() {
        let is_bit_set = k.bit(t);
        if is_swapped != is_bit_set {
            (x2, x3) = (x3, x2);
            (z2, z3) = (z3, z2);
        }
        is_swapped = is_bit_set;
        let a = fadd(&x2, &z2);
        let aa = fmul(&a, &a);
        let b = fsub(&x2, &z2);
        let bb = fmul(&b, &b);
        let e = fsub(&aa, &bb);
        let c = fadd(&x3, &z3);
        let d = fsub(&x3, &z3);
        let da = fmul(&d, &a);
        let cb = fmul(&c, &b);
        let sum = fadd(&da, &cb);
        x3 = fmul(&sum, &sum);
        let difference = fsub(&da, &cb);
        z3 = fmul(&x1, &fmul(&difference, &difference));
        x2 = fmul(&aa, &bb);
        z2 = fmul(&e, &fadd(&aa, &fmul(&a24, &e)));
    }
    if is_swapped {
        (x2, z2) = (x3, z3);
    }
    fmul(&x2, &z2.modpow(&(&*P - 2u8), &P))
}

fn to_reference(point: &EdwardsPoint) -> Coordinates {
    let affine = point.to_affine();
    (int(&affine.x()), int(&affine.y()))
}

fn setup_point(reference: &Coordinates) -> EdwardsPoint {
    assert!(is_on_curve(reference));
    let affine = CompressedEdwardsY(encode_as_rfc_8032(reference))
        .decompress_unchecked()
        .unwrap();
    assert_eq!((int(&affine.x()), int(&affine.y())), *reference);
    affine.to_edwards()
}

fn setup_projective_point(reference: &Coordinates, rng: &mut ChaCha8Rng) -> EdwardsPoint {
    let other = setup_curve_reference(rng);
    let rest = add(reference, &negate(&other));
    let sum = setup_point(&rest) + setup_point(&other);
    assert_eq!(to_reference(&sum), *reference);
    sum
}

fn random_bytes<const N: usize>(rng: &mut ChaCha8Rng) -> [u8; N] {
    let mut out = [0; N];
    rng.fill_bytes(&mut out);
    out
}

fn random_below(rng: &mut ChaCha8Rng, bound: &BigUint) -> BigUint {
    int(&random_bytes::<120>(rng)) % bound
}

fn setup_curve_reference(rng: &mut ChaCha8Rng) -> Coordinates {
    loop {
        let mut bytes = random_bytes::<57>(rng);
        bytes[56] &= 0x80;
        if let Some(point) = decode_as_rfc_8032(&bytes) {
            return point;
        }
    }
}

fn setup_subgroup_reference(rng: &mut ChaCha8Rng) -> Coordinates {
    mul(&big(4), &setup_curve_reference(rng))
}

fn setup_references(rng: &mut ChaCha8Rng, random: usize) -> Vec<(Coordinates, bool)> {
    let low_order = points_of_low_order();
    let mut references = Vec::new();
    for (i, torsion) in low_order.iter().enumerate() {
        let mixed = add(&generator(), torsion);
        references.push((torsion.clone(), i == 0));
        references.push((negate(&mixed), i == 0));
        references.push((mixed, i == 0));
    }
    for i in 0..random {
        let mixed = add(&setup_subgroup_reference(rng), &low_order[i % 4]);
        references.push((negate(&mixed), i % 4 == 0));
        references.push((mixed, i % 4 == 0));
    }
    references
}

struct Sample {
    reference: Coordinates,
    is_in_subgroup: bool,
    point: EdwardsPoint,
}

fn setup_samples(rng: &mut ChaCha8Rng, random: usize) -> Vec<Sample> {
    let mut samples = Vec::new();
    for (reference, is_in_subgroup) in setup_references(rng, random) {
        samples.push(Sample {
            point: setup_point(&reference),
            is_in_subgroup,
            reference: reference.clone(),
        });
        samples.push(Sample {
            point: setup_projective_point(&reference, rng),
            is_in_subgroup,
            reference,
        });
    }
    samples
}

fn setup_edge_scalars(rng: &mut ChaCha8Rng) -> Vec<BigUint> {
    let l = &*L;
    let mut scalars = vec![
        big(0),
        big(1),
        big(2),
        big(3),
        big(4),
        big(15),
        big(16),
        big(17),
        big(255),
        big(256),
        l - 1u8,
        l - 2u8,
        l - 4u8,
        (l + 1u8) >> 1u32,
        (l - 1u8) >> 1u32,
        BigUint::from(1u8) << 445u32,
        (BigUint::from(1u8) << 445u32) - 1u8,
        (BigUint::from(1u8) << 446u32) % l,
        BigUint::from(1u8) << 224u32,
    ];
    for _ in 0..2 {
        scalars.push(random_below(rng, l));
    }
    scalars
}

fn edwards_scalar(k: &BigUint) -> EdwardsScalar {
    let scalar = EdwardsScalar::from_bytes_mod_order_slice(&k.to_bytes_le());
    assert_eq!(int(&scalar.to_bytes_rfc_8032()), k % &*L);
    scalar
}

fn decaf_scalar(k: &BigUint) -> DecafScalar {
    let scalar = DecafScalar::from_bytes_mod_order_slice(&k.to_bytes_le());
    assert_eq!(int(&scalar.to_bytes()), k % &*L);
    scalar
}

#[test]
fn the_edwards_reference_is_sound() {
    let mut rng = ChaCha8Rng::from_seed([1; 32]);
    let g = generator();
    assert!(is_on_curve(&g));
    assert!(is_in_subgroup(&g));
    assert_eq!(montgomery_u(&g), big(5));

    let [zero, order_two, order_four, other_order_four] = points_of_low_order();
    for torsion in points_of_low_order() {
        assert!(is_on_curve(&torsion));
        assert_eq!(mul(&big(4), &torsion), zero);
    }
    assert_eq!(add(&order_four, &order_four), order_two);
    assert_eq!(add(&order_four, &order_two), other_order_four);
    assert_ne!(add(&g, &order_two), g);

    let point = setup_curve_reference(&mut rng);
    assert!(is_on_curve(&point));
    let mut multiple = identity();
    for k in 0..40 {
        assert_eq!(mul(&big(k), &point), multiple);
        assert!(is_sum(&multiple, &point, &add(&multiple, &point)));
        multiple = add(&multiple, &point);
    }
    assert!(!is_sum(&point, &point, &point));
    assert!(is_in_subgroup(&mul(&big(4), &point)));
    assert!(!is_in_subgroup(&add(&mul(&big(4), &point), &order_four)));

    let k = random_below(&mut rng, &L);
    assert_eq!(montgomery_u(&mul(&k, &g)), ladder_of_rfc_7748(&k, &big(5)));
}

#[test]
fn the_constants_are_the_points_of_rfc_8032() {
    assert_eq!(to_reference(&EdwardsPoint::GENERATOR), generator());
    assert_eq!(to_reference(&EdwardsPoint::IDENTITY), identity());
    assert_eq!(
        (
            int(&AffinePoint::GENERATOR.x()),
            int(&AffinePoint::GENERATOR.y())
        ),
        generator()
    );
    assert_eq!(
        (
            int(&AffinePoint::IDENTITY.x()),
            int(&AffinePoint::IDENTITY.y())
        ),
        identity()
    );
    assert_eq!(
        CompressedEdwardsY::GENERATOR.0,
        encode_as_rfc_8032(&generator())
    );
    assert_eq!(
        to_reference(&EdwardsPoint::from(EdwardsSubgroupPoint::GENERATOR)),
        generator()
    );
    assert!(is_sum(
        &generator(),
        &generator(),
        &to_reference(&(EdwardsPoint::GENERATOR + EdwardsPoint::GENERATOR))
    ));
    let order_four = &points_of_low_order()[2];
    assert!(is_sum(
        &generator(),
        order_four,
        &to_reference(&(EdwardsPoint::GENERATOR + setup_point(order_four)))
    ));
    assert_eq!(AffinePoint::default(), AffinePoint::IDENTITY);
    assert_eq!(
        CompressedEdwardsY::default().0,
        encode_as_rfc_8032(&identity())
    );
}

fn is_accepted_as_in_rfc_8032(bytes: &[u8; 57]) -> bool {
    let expected = decode_as_rfc_8032(bytes);
    let decoded: Option<AffinePoint> = CompressedEdwardsY(*bytes).decompress_unchecked().into();
    assert_eq!(
        decoded.is_some(),
        expected.is_some(),
        "acceptance of {bytes:02x?}"
    );
    let Some(affine) = decoded else {
        return false;
    };
    assert_eq!((int(&affine.x()), int(&affine.y())), expected.unwrap());
    assert_eq!(affine.compress().0, *bytes);
    assert_eq!(affine.to_edwards().compress().0, *bytes);
    assert_eq!(<[u8; 57]>::from(affine.to_edwards()), *bytes);
    assert_eq!(AffinePoint::from(affine.to_edwards()), affine);
    assert_eq!(EdwardsPoint::from(affine), affine.to_edwards());
    true
}

#[test]
fn decompress_unchecked_accepts_the_encodings_of_rfc_8032_among_random_bytes() {
    let mut rng = ChaCha8Rng::from_seed([2; 32]);
    let mut accepted = 0;
    for i in 0..300 {
        let mut bytes = random_bytes::<57>(&mut rng);
        if i % 3 != 0 {
            bytes[56] &= 0x80;
        }
        accepted += usize::from(is_accepted_as_in_rfc_8032(&bytes));
    }
    assert!((60..140).contains(&accepted), "{accepted}");
}

#[test]
fn decompress_unchecked_accepts_the_encodings_of_rfc_8032_at_the_edges() {
    let p = &*P;
    let two_448 = BigUint::from(1u8) << 448u32;
    let g = generator();
    let ys = [
        big(0),
        big(1),
        big(2),
        big(3),
        p - 1u8,
        p - 2u8,
        p.clone(),
        p + 1u8,
        p + 2u8,
        &two_448 - 1u8,
        &two_448 - 2u8,
        (BigUint::from(1u8) << 224u32) - 1u8,
        BigUint::from(1u8) << 224u32,
        BigUint::from(1u8) << 447u32,
        g.1.clone(),
        fneg(&g.1),
    ];
    let mut accepted = 0;
    for y in &ys {
        for last in (0..8).map(|bit| 1 << bit).chain([0x00, 0x7f, 0x81, 0xff]) {
            let mut bytes: [u8; 57] = le(y);
            bytes[56] = last;
            let is_accepted = is_accepted_as_in_rfc_8032(&bytes);
            assert!(!is_accepted || (y < p && last & 0x7f == 0));
            accepted += usize::from(is_accepted);
        }
    }
    assert!(accepted >= 8, "{accepted}");

    for torsion in points_of_low_order() {
        let bytes = encode_as_rfc_8032(&torsion);
        assert!(is_accepted_as_in_rfc_8032(&bytes));
        let mut flipped = bytes;
        flipped[56] ^= 0x80;
        assert_eq!(is_accepted_as_in_rfc_8032(&flipped), torsion.0 != big(0));
    }
}

#[test]
fn decompress_unchecked_refuses_a_y_coordinate_of_the_modulus_or_more() {
    let mut rng = ChaCha8Rng::from_seed([3; 32]);
    let mut found = 0;
    while found < 12 {
        let y = int(&random_bytes::<28>(&mut rng));
        let canonical: [u8; 57] = le(&y);
        if decode_as_rfc_8032(&canonical).is_none() {
            continue;
        }
        found += 1;
        assert!(is_accepted_as_in_rfc_8032(&canonical));
        for sign in [0x00, 0x80] {
            let mut non_canonical: [u8; 57] = le(&(&y + &*P));
            non_canonical[56] = sign;
            assert!(bool::from(
                CompressedEdwardsY(non_canonical)
                    .decompress_unchecked()
                    .is_none()
            ));
            assert!(!is_accepted_as_in_rfc_8032(&non_canonical));
        }
    }
}

#[test]
fn the_checked_decoders_accept_exactly_the_points_of_the_subgroup() {
    let mut rng = ChaCha8Rng::from_seed([4; 32]);
    let references = setup_references(&mut rng, 8);
    for (reference, is_in_subgroup) in &references {
        let bytes = encode_as_rfc_8032(reference);
        let compressed = CompressedEdwardsY(bytes);
        let point = setup_point(reference);

        let checked: Option<AffinePoint> = compressed.decompress().into();
        let subgroup: Option<EdwardsSubgroupPoint> =
            EdwardsSubgroupPoint::decompress(&compressed).into();
        let converted = EdwardsPoint::try_from(&bytes);
        let from_bytes: Option<EdwardsSubgroupPoint> =
            EdwardsSubgroupPoint::from_bytes(&ByteRepr(bytes)).into();
        let from_bytes_unchecked: Option<EdwardsSubgroupPoint> =
            EdwardsSubgroupPoint::from_bytes_unchecked(&ByteRepr(bytes)).into();

        assert_eq!(checked.is_some(), *is_in_subgroup);
        assert_eq!(subgroup.is_some(), *is_in_subgroup);
        assert_eq!(converted.is_ok(), *is_in_subgroup);
        assert_eq!(from_bytes.is_some(), *is_in_subgroup);
        assert_eq!(from_bytes_unchecked.is_some(), *is_in_subgroup);
        if *is_in_subgroup {
            assert_eq!(checked.unwrap(), point.to_affine());
            assert_eq!(to_reference(&converted.unwrap()), *reference);
            assert_eq!(subgroup.unwrap().compress().0, bytes);
            assert_eq!(from_bytes.unwrap().to_bytes().0, bytes);
            assert_eq!(from_bytes_unchecked.unwrap(), subgroup.unwrap());
            assert_eq!(EdwardsPoint::from(subgroup.unwrap()), point);
        }
    }
    let inside = references.iter().filter(|reference| reference.1).count();
    assert!(inside >= 6 && references.len() - inside >= 12);
}

#[test]
fn unary_operations_match_the_reference_on_the_whole_curve() {
    let mut rng = ChaCha8Rng::from_seed([5; 32]);
    for Sample {
        reference,
        is_in_subgroup,
        point,
    } in setup_samples(&mut rng, 8)
    {
        let encoded = encode_as_rfc_8032(&reference);
        assert_eq!(to_reference(&point), reference);
        assert_eq!(point.compress().0, encoded);
        assert_eq!(point.to_affine().compress().0, encoded);
        assert_eq!(<[u8; 57]>::from(point), encoded);
        assert!(is_sum(
            &reference,
            &reference,
            &to_reference(&point.double())
        ));
        assert_eq!(to_reference(&-point), negate(&reference));
        assert_eq!(to_reference(&-&point), negate(&reference));
        assert_eq!(bool::from(point.is_identity()), reference == identity());
        assert_eq!(bool::from(point.is_torsion_free()), is_in_subgroup);
        assert_eq!(
            bool::from(EdwardsSubgroupPoint::new(point).is_some()),
            is_in_subgroup
        );

        let u = point.to_montgomery();
        assert_eq!(int(&u.0), montgomery_u(&reference));
        assert_eq!(int(u.as_bytes()), montgomery_u(&reference));
        assert!(bool::from(u.ct_eq(&MontgomeryPoint(u.0))));
        assert_eq!(
            bool::from(u.ct_eq(&MontgomeryPoint::GENERATOR)),
            montgomery_u(&reference) == big(5)
        );

        let cleared = EdwardsSubgroupPoint::from_cleared_cofactor(&point);
        let expected = mul(&big(4), &reference);
        assert_eq!(to_reference(&EdwardsPoint::from(cleared)), expected);
        assert_eq!(cleared.compress().0, encode_as_rfc_8032(&expected));
        assert_eq!(bool::from(cleared.is_identity()), expected == identity());
        assert_eq!(
            EdwardsSubgroupPoint::decompress(&cleared.compress()).unwrap(),
            cleared
        );
    }
}

#[test]
fn binary_operations_match_the_reference_on_the_whole_curve() {
    let mut rng = ChaCha8Rng::from_seed([6; 32]);
    let samples = setup_samples(&mut rng, 2);
    let forms: Vec<(AffinePoint, CompressedEdwardsY)> = samples
        .iter()
        .map(|sample| (sample.point.to_affine(), sample.point.compress()))
        .collect();
    let mut equal_pairs = 0;
    for (a, (a_affine, a_compressed)) in samples.iter().zip(&forms) {
        for (b, (b_affine, b_compressed)) in samples.iter().zip(&forms) {
            let (p, q) = (a.point, b.point);
            let sum = p + q;
            assert!(is_sum(&a.reference, &b.reference, &to_reference(&sum)));
            assert_eq!(&p + &q, sum);
            assert_eq!(p + &q, sum);
            assert_eq!(&p + q, sum);
            let mut assigned = p;
            assigned += q;
            assert_eq!(assigned, sum);
            let mut assigned = p;
            assigned += &q;
            assert_eq!(assigned, sum);
            assert_eq!([p, q].iter().sum::<EdwardsPoint>(), sum);
            assert_eq!([p, q].into_iter().sum::<EdwardsPoint>(), sum);

            let difference = p - q;
            assert!(is_sum(
                &a.reference,
                &negate(&b.reference),
                &to_reference(&difference)
            ));
            assert_eq!(&p - &q, difference);
            assert_eq!(p - &q, difference);
            assert_eq!(&p - q, difference);
            let mut assigned = p;
            assigned -= q;
            assert_eq!(assigned, difference);
            let mut assigned = p;
            assigned -= &q;
            assert_eq!(assigned, difference);

            let is_equal = a.reference == b.reference;
            equal_pairs += usize::from(is_equal);
            assert_eq!(p == q, is_equal);
            assert_eq!(bool::from(p.ct_eq(&q)), is_equal);
            assert_eq!(a_affine == b_affine, is_equal);
            assert_eq!(bool::from(a_affine.ct_eq(b_affine)), is_equal);
            assert_eq!(a_compressed == b_compressed, is_equal);
            assert_eq!(bool::from(a_compressed.ct_eq(b_compressed)), is_equal);

            assert_eq!(EdwardsPoint::conditional_select(&p, &q, Choice::from(0)), p);
            assert_eq!(EdwardsPoint::conditional_select(&p, &q, Choice::from(1)), q);
            assert_eq!(
                AffinePoint::conditional_select(a_affine, b_affine, Choice::from(1)),
                *b_affine
            );
        }
    }
    assert_eq!(equal_pairs, 2 * samples.len());
    assert_eq!(
        Vec::<EdwardsPoint>::new().into_iter().sum::<EdwardsPoint>(),
        EdwardsPoint::IDENTITY
    );
}

#[test]
fn scalar_multiplication_matches_the_reference_on_the_whole_curve() {
    let mut rng = ChaCha8Rng::from_seed([7; 32]);
    let low_order = points_of_low_order();
    let references = [
        generator(),
        add(&setup_subgroup_reference(&mut rng), &low_order[1]),
        add(&setup_subgroup_reference(&mut rng), &low_order[2]),
    ];
    let scalars = setup_edge_scalars(&mut rng);
    for (i, reference) in references.iter().enumerate() {
        let point = if i % 2 == 0 {
            setup_point(reference)
        } else {
            setup_projective_point(reference, &mut rng)
        };
        for k in &scalars {
            let product = point * edwards_scalar(k);
            assert_eq!(to_reference(&product), mul(k, reference), "k = {k}");
        }
    }
}

#[test]
fn every_form_of_the_scalar_multiplication_gives_the_same_point() {
    let mut rng = ChaCha8Rng::from_seed([8; 32]);
    let low_order = points_of_low_order();
    let references = [
        add(&generator(), &low_order[1]),
        add(&setup_subgroup_reference(&mut rng), &low_order[2]),
        low_order[3].clone(),
    ];
    let scalars = [
        big(0),
        big(1),
        big(2),
        &*L - 1u8,
        random_below(&mut rng, &L),
    ];
    for reference in &references {
        let point = setup_projective_point(reference, &mut rng);
        for k in &scalars {
            let scalar = edwards_scalar(k);
            let product = point * scalar;
            assert_eq!(to_reference(&product), mul(k, reference), "k = {k}");

            let expected = product.compress();
            assert_eq!((&point * &scalar).compress(), expected);
            assert_eq!((point * &scalar).compress(), expected);
            assert_eq!((&point * scalar).compress(), expected);
            assert_eq!((scalar * point).compress(), expected);
            assert_eq!((&scalar * &point).compress(), expected);
            let mut assigned = point;
            assigned *= scalar;
            assert_eq!(assigned.compress(), expected);
            let mut assigned = point;
            assigned *= &scalar;
            assert_eq!(assigned.compress(), expected);
        }
    }
}

#[test]
fn subgroup_points_match_the_reference() {
    let mut rng = ChaCha8Rng::from_seed([9; 32]);
    let g = generator();
    let mut points = vec![
        (identity(), EdwardsSubgroupPoint::IDENTITY),
        (g.clone(), EdwardsSubgroupPoint::GENERATOR),
    ];
    for _ in 0..2 {
        let reference = setup_subgroup_reference(&mut rng);
        let point = EdwardsSubgroupPoint::new(setup_point(&reference)).unwrap();
        points.push((reference, point));
        let random = EdwardsSubgroupPoint::random(&mut rng);
        let reference = to_reference(&EdwardsPoint::from(random));
        assert!(is_in_subgroup(&reference));
        assert!(reference != identity());
        points.push((reference, random));
    }

    let value = |point: &EdwardsSubgroupPoint| to_reference(&EdwardsPoint::from(*point));
    let scalars = [
        big(0),
        big(1),
        big(2),
        big(255),
        &*L - 1u8,
        random_below(&mut rng, &L),
    ];
    for (ra, a) in &points {
        assert_eq!(value(&-*a), negate(ra));
        assert!(is_sum(ra, ra, &value(&a.double())));
        assert!(is_sum(ra, ra, &value(&Group::double(a))));
        assert_eq!(bool::from(Group::is_identity(a)), *ra == identity());
        assert_eq!(a.to_bytes().0, encode_as_rfc_8032(ra));
        for (rb, b) in &points {
            let sum = *a + *b;
            assert!(is_sum(ra, rb, &value(&sum)));
            assert_eq!(*a + b, sum);
            let mut assigned = *a;
            assigned += *b;
            assert_eq!(assigned, sum);
            let mut assigned = *a;
            assigned += b;
            assert_eq!(assigned, sum);
            assert_eq!([*a, *b].iter().sum::<EdwardsSubgroupPoint>(), sum);
            assert_eq!([*a, *b].into_iter().sum::<EdwardsSubgroupPoint>(), sum);

            let difference = *a - *b;
            assert!(is_sum(ra, &negate(rb), &value(&difference)));
            assert_eq!(*a - b, difference);
            let mut assigned = *a;
            assigned -= *b;
            assert_eq!(assigned, difference);
            let mut assigned = *a;
            assigned -= b;
            assert_eq!(assigned, difference);

            assert_eq!(*a == *b, ra == rb);
            assert_eq!(bool::from(a.ct_eq(b)), ra == rb);
            assert_eq!(
                EdwardsSubgroupPoint::conditional_select(a, b, Choice::from(1)),
                *b
            );
        }
        for k in &scalars {
            let scalar = edwards_scalar(k);
            let product = *a * scalar;
            assert_eq!(value(&product), mul(k, ra), "k = {k}");
            assert_eq!(*a * &scalar, product);
            let mut assigned = *a;
            assigned *= scalar;
            assert_eq!(assigned, product);
            let mut assigned = *a;
            assigned *= &scalar;
            assert_eq!(assigned, product);
        }
    }
    for k in &setup_edge_scalars(&mut rng) {
        assert_eq!(
            value(&EdwardsSubgroupPoint::mul_by_generator(&edwards_scalar(k))),
            mul(k, &g),
            "k = {k}"
        );
    }
    assert_eq!(value(&EdwardsSubgroupPoint::generator()), g);
    assert_eq!(value(&EdwardsSubgroupPoint::identity()), identity());
}

macro_rules! scalar_tests {
    ($module:ident, $scalar:ident, $to_bytes:ident, $len:literal, $seed:literal) => {
        mod $module {
            use super::*;

            fn value(s: &$scalar) -> BigUint {
                let bytes = s.$to_bytes();
                assert_eq!(bytes.len(), $len);
                let n = int(&bytes);
                assert!(n < *L, "the encoding is not reduced");
                n
            }

            fn scalar(n: &BigUint) -> $scalar {
                let s = $scalar::from_bytes_mod_order_slice(&n.to_bytes_le());
                assert_eq!(value(&s), n % &*L);
                s
            }

            fn is_square(n: &BigUint) -> bool {
                *n == big(0) || n.modpow(&((&*L - 1u8) >> 1u32), &L) == big(1)
            }

            fn setup_values(rng: &mut ChaCha8Rng) -> Vec<BigUint> {
                let l = &*L;
                let mut values = vec![
                    big(0),
                    big(1),
                    big(2),
                    l - 1u8,
                    l - 2u8,
                    (l + 1u8) >> 1u32,
                    (l - 1u8) >> 1u32,
                    BigUint::from(1u8) << 445u32,
                    (BigUint::from(1u8) << 446u32) % l,
                    (BigUint::from(1u8) << 448u32) % l,
                    BigUint::from(u64::MAX),
                    BigUint::from(1u8) << 64u32,
                ];
                for _ in 0..6 {
                    values.push(random_below(rng, l));
                }
                values
            }

            #[test]
            fn reduction_of_any_length_matches_the_integers() {
                let mut rng = ChaCha8Rng::from_seed([$seed; 32]);
                let l_bytes: [u8; 56] = le(&L);
                for len in 0..=400usize {
                    let mut inputs = vec![vec![0xffu8; len], vec![0u8; len]];
                    for _ in 0..6 {
                        let mut bytes = vec![0u8; len];
                        rng.fill_bytes(&mut bytes);
                        inputs.push(bytes);
                    }
                    for delta in [0u8, 1, 2] {
                        let mut bytes = vec![0u8; len];
                        for chunk in bytes.chunks_mut(56) {
                            let n = chunk.len();
                            chunk.copy_from_slice(&l_bytes[..n]);
                            chunk[0] = chunk[0].wrapping_sub(1).wrapping_add(delta);
                        }
                        inputs.push(bytes);
                    }
                    for bytes in inputs {
                        let s = $scalar::from_bytes_mod_order_slice(&bytes);
                        assert_eq!(value(&s), int(&bytes) % &*L, "length {len}");
                    }
                }
            }

            #[test]
            fn fixed_length_reductions_match_the_integers() {
                let mut rng = ChaCha8Rng::from_seed([$seed + 1; 32]);
                let l = &*L;
                let mut narrow = vec![[0xff; $len], [0; $len]];
                let mut wide = vec![[0xff; 2 * $len], [0; 2 * $len]];
                for n in [l - 1u8, l.clone(), l + 1u8, l * 2u8, l * 3u8, l * 4u8 - 1u8] {
                    narrow.push(le(&n));
                    wide.push(le(&n));
                    wide.push(le(&(&n << 448u32)));
                    wide.push(le(&(&n * l)));
                }
                for _ in 0..200 {
                    narrow.push(random_bytes(&mut rng));
                    wide.push(random_bytes(&mut rng));
                }
                for bytes in narrow {
                    assert_eq!(
                        value(&$scalar::from_bytes_mod_order(&bytes)),
                        int(&bytes) % l
                    );
                }
                for bytes in wide {
                    assert_eq!(
                        value(&$scalar::from_bytes_mod_order_wide(&bytes)),
                        int(&bytes) % l
                    );
                }
            }

            #[test]
            fn only_canonical_bytes_decode() {
                let mut rng = ChaCha8Rng::from_seed([$seed + 2; 32]);
                let l = &*L;
                let limit = BigUint::from(1u8) << (8 * $len);
                let mut values = vec![
                    big(0),
                    big(1),
                    l - 2u8,
                    l - 1u8,
                    l.clone(),
                    l + 1u8,
                    l + 2u8,
                    (BigUint::from(1u8) << 446u32) - 1u8,
                    BigUint::from(1u8) << 446u32,
                    BigUint::from(1u8) << 447u32,
                    (BigUint::from(1u8) << 448u32) - 1u8,
                    &limit - 1u8,
                    l * 2u8,
                    l * 2u8 - 1u8,
                    l * 4u8 - 1u8,
                    l * 4u8,
                ];
                for bit in 446..(8 * $len) {
                    values.push((l - 1u8) + (BigUint::from(1u8) << bit));
                    values.push(BigUint::from(1u8) << bit);
                }
                for _ in 0..300 {
                    values.push(random_below(&mut rng, &limit));
                    values.push(random_below(&mut rng, l));
                }
                let mut rejected = 0;
                for n in values {
                    let n = n % &limit;
                    let bytes: [u8; $len] = le(&n);
                    let decoded: Option<$scalar> = $scalar::from_canonical_bytes(&bytes).into();
                    let repr: Option<$scalar> = $scalar::from_repr(ByteRepr(bytes)).into();
                    let repr_vartime = $scalar::from_repr_vartime(ByteRepr(bytes));
                    assert_eq!(decoded.is_some(), n < *l, "n = {n}");
                    assert_eq!(repr.is_some(), n < *l);
                    assert_eq!(repr_vartime.is_some(), n < *l);
                    if let Some(s) = decoded {
                        assert_eq!(value(&s), n);
                        assert_eq!(s.$to_bytes(), bytes);
                        assert_eq!(s.to_repr().0, bytes);
                        assert_eq!(repr.unwrap(), s);
                    } else {
                        rejected += 1;
                    }
                }
                assert!(rejected > 100);
            }

            #[test]
            fn unary_operations_match_the_integers() {
                let mut rng = ChaCha8Rng::from_seed([$seed + 3; 32]);
                let l = &*L;
                for x in &setup_values(&mut rng) {
                    let a = scalar(x);
                    assert_eq!(value(&-a), (l - x) % l);
                    assert_eq!(value(&-&a), (l - x) % l);
                    assert_eq!(value(&a.double()), (x + x) % l);
                    assert_eq!(value(&Field::double(&a)), (x + x) % l);
                    assert_eq!(value(&a.square()), (x * x) % l);
                    assert_eq!(value(&Field::square(&a)), (x * x) % l);
                    assert_eq!(value(&a.cube()), (x * x * x) % l);
                    assert_eq!(value(&a.div_by_2()), (x * ((l + 1u8) >> 1u32)) % l);
                    assert_eq!(bool::from(a.is_zero()), *x == big(0));
                    assert_eq!(bool::from(Field::is_zero(&a)), *x == big(0));
                    assert_eq!(a.is_zero_vartime(), *x == big(0));
                    assert_eq!(bool::from(a.is_odd()), x.bit(0));
                    assert_eq!(bool::from(a.is_even()), !x.bit(0));

                    let inverse: Option<$scalar> = a.invert().into();
                    let field_inverse: Option<$scalar> = Field::invert(&a).into();
                    assert_eq!(inverse.is_some(), *x != big(0));
                    assert_eq!(field_inverse, inverse);
                    if let Some(inverse) = inverse {
                        assert_eq!((value(&inverse) * x) % l, big(1));
                    }

                    let root: Option<$scalar> = a.sqrt().into();
                    assert_eq!(root.is_some(), is_square(x), "sqrt of {x}");
                    if let Some(root) = root {
                        let r = value(&root);
                        assert_eq!((&r * &r) % l, *x);
                    }
                    let (is_residue, alt) = a.sqrt_alt();
                    assert_eq!(bool::from(is_residue), is_square(x));
                    let r = value(&alt);
                    if is_square(x) {
                        assert_eq!((&r * &r) % l, *x);
                    } else {
                        assert_eq!((&r * &r) % l, (x * (l - 1u8)) % l);
                    }

                    assert_eq!(value(&a.pow([5u64])), x.modpow(&big(5), l));
                    assert_eq!(
                        value(&a.pow_vartime([u64::MAX, 3])),
                        x.modpow(&((big(3) << 64u32) + u64::MAX), l)
                    );
                }
                assert_eq!(value(&$scalar::ZERO), big(0));
                assert_eq!(value(&$scalar::ONE), big(1));
                assert_eq!(value(&<$scalar as Field>::ZERO), big(0));
                assert_eq!(value(&<$scalar as Field>::ONE), big(1));
                assert_eq!(value(&$scalar::default()), big(0));
                assert_eq!(value(&$scalar::from(u8::MAX)), big(u64::from(u8::MAX)));
                assert_eq!(value(&$scalar::from(u16::MAX)), big(u64::from(u16::MAX)));
                assert_eq!(value(&$scalar::from(u32::MAX)), big(u64::from(u32::MAX)));
                assert_eq!(value(&$scalar::from(u64::MAX)), big(u64::MAX));
                for v in [
                    0u128,
                    1,
                    u128::from(u64::MAX),
                    1 << 64,
                    u128::MAX,
                    0x1234_5678_9abc_def0_0fed_cba9_8765_4321,
                ] {
                    assert_eq!(value(&$scalar::from_u128(v)), BigUint::from(v));
                }
            }

            #[test]
            fn binary_operations_match_the_integers() {
                let mut rng = ChaCha8Rng::from_seed([$seed + 4; 32]);
                let l = &*L;
                let values = setup_values(&mut rng);
                for x in &values {
                    let a = scalar(x);
                    for y in &values {
                        let b = scalar(y);
                        let sum = (x + y) % l;
                        let difference = (x + l - y) % l;
                        let product = (x * y) % l;

                        assert_eq!(value(&(a + b)), sum);
                        assert_eq!(value(&(&a + &b)), sum);
                        assert_eq!(value(&(a + &b)), sum);
                        assert_eq!(value(&(&a + b)), sum);
                        let mut c = a;
                        c += b;
                        assert_eq!(value(&c), sum);
                        let mut c = a;
                        c += &b;
                        assert_eq!(value(&c), sum);

                        assert_eq!(value(&(a - b)), difference);
                        assert_eq!(value(&(&a - &b)), difference);
                        assert_eq!(value(&(a - &b)), difference);
                        assert_eq!(value(&(&a - b)), difference);
                        let mut c = a;
                        c -= b;
                        assert_eq!(value(&c), difference);
                        let mut c = a;
                        c -= &b;
                        assert_eq!(value(&c), difference);

                        assert_eq!(value(&(a * b)), product);
                        assert_eq!(value(&(&a * &b)), product);
                        assert_eq!(value(&(a * &b)), product);
                        assert_eq!(value(&(&a * b)), product);
                        let mut c = a;
                        c *= b;
                        assert_eq!(value(&c), product);
                        let mut c = a;
                        c *= &b;
                        assert_eq!(value(&c), product);

                        assert_eq!(a == b, x == y);
                        assert_eq!(bool::from(a.ct_eq(&b)), x == y);
                        assert_eq!(
                            value(&$scalar::conditional_select(&a, &b, Choice::from(0))),
                            *x
                        );
                        assert_eq!(
                            value(&$scalar::conditional_select(&a, &b, Choice::from(1))),
                            *y
                        );
                        assert_eq!(value(&[a, b].iter().sum::<$scalar>()), sum);
                        assert_eq!(value(&[a, b].into_iter().sum::<$scalar>()), sum);
                        assert_eq!(value(&[a, b].iter().product::<$scalar>()), product);
                        assert_eq!(value(&[a, b].into_iter().product::<$scalar>()), product);
                    }
                }
                assert_eq!(
                    value(&Vec::<$scalar>::new().into_iter().sum::<$scalar>()),
                    big(0)
                );
                assert_eq!(
                    value(&Vec::<$scalar>::new().into_iter().product::<$scalar>()),
                    big(1)
                );
            }

            #[test]
            fn sqrt_ratio_meets_the_contract_of_the_field_trait() {
                let mut rng = ChaCha8Rng::from_seed([$seed + 5; 32]);
                let l = &*L;
                let values = [
                    big(0),
                    big(1),
                    big(2),
                    l - 1u8,
                    random_below(&mut rng, l),
                    random_below(&mut rng, l),
                ];
                let (mut squares, mut non_squares) = (0, 0);
                for x in &values {
                    for y in &values {
                        let (is_residue, root) = $scalar::sqrt_ratio(&scalar(x), &scalar(y));
                        let r = value(&root);
                        if *x == big(0) {
                            assert!(bool::from(is_residue));
                            assert_eq!(r, big(0));
                        } else if *y == big(0) {
                            assert!(!bool::from(is_residue));
                            assert_eq!(r, big(0));
                        } else {
                            let ratio = (x * y.modpow(&(l - 2u8), l)) % l;
                            assert_eq!(bool::from(is_residue), is_square(&ratio));
                            if is_square(&ratio) {
                                squares += 1;
                                assert_eq!((&r * &r) % l, ratio);
                            } else {
                                non_squares += 1;
                                assert_eq!((&r * &r) % l, (ratio * (l - 1u8)) % l);
                            }
                        }
                    }
                }
                assert!(squares >= 5 && non_squares >= 5, "{squares} {non_squares}");
            }

            #[test]
            fn random_scalars_are_the_wide_reduction_of_the_bytes_of_the_generator() {
                let mut rng = ChaCha8Rng::from_seed([$seed + 6; 32]);
                let mut copy = ChaCha8Rng::from_seed([$seed + 6; 32]);
                for _ in 0..32 {
                    let s = <$scalar as Field>::random(&mut rng);
                    let bytes = random_bytes::<{ 2 * $len }>(&mut copy);
                    assert_eq!(value(&s), int(&bytes) % &*L);
                }
                for _ in 0..32 {
                    let s = $scalar::random(&mut rng);
                    let bytes = random_bytes::<112>(&mut copy);
                    assert_eq!(value(&s), int(&bytes) % &*L);
                }
            }
        }
    };
}

scalar_tests!(decaf_scalar, DecafScalar, to_bytes, 56, 20);
scalar_tests!(edwards_scalar, EdwardsScalar, to_bytes_rfc_8032, 57, 40);

#[test]
fn the_two_scalar_types_convert_without_change() {
    let mut rng = ChaCha8Rng::from_seed([60; 32]);
    for _ in 0..32 {
        let n = random_below(&mut rng, &L);
        let d = decaf_scalar(&n);
        let e = edwards_scalar(&n);
        assert_eq!(EdwardsScalar::from(d), e);
        assert_eq!(DecafScalar::from(e), d);
        assert_eq!(&e.to_bytes_rfc_8032()[..56], &d.to_bytes()[..]);
        assert_eq!(e.to_bytes_rfc_8032()[56], 0);
    }
}

fn sqrt_ratio_m1(u: &BigUint, v: &BigUint) -> (bool, BigUint) {
    let r = fmul(u, &fmul(u, v).modpow(&((&*P - 3u8) >> 2u32), &P));
    let check = fmul(v, &fmul(&r, &r));
    (check == u % &*P, non_negative(&r))
}

fn decode_as_rfc_9496(bytes: &[u8; 56]) -> Option<Coordinates> {
    let s = int(bytes);
    if s >= *P || s.bit(0) {
        return None;
    }
    let ss = fmul(&s, &s);
    let u1 = fadd(&big(1), &ss);
    let u2 = fsub(&fmul(&u1, &u1), &fmul(&big(4), &fmul(&D, &ss)));
    let (is_square, invsqrt) = sqrt_ratio_m1(&big(1), &fmul(&u2, &fmul(&u1, &u1)));
    let u3 = non_negative(&fmul(
        &fmul(&big(2), &s),
        &fmul(&invsqrt, &fmul(&u1, &SQRT_MINUS_D)),
    ));
    let x = fmul(&fmul(&u3, &invsqrt), &fmul(&u2, &INVSQRT_MINUS_D));
    let y = fmul(&fsub(&big(1), &ss), &fmul(&invsqrt, &u1));
    is_square.then_some((x, y))
}

fn encode_as_rfc_9496(a: &Coordinates) -> [u8; 56] {
    let (x0, y0) = a;
    let t0 = fmul(x0, y0);
    let u1 = fmul(&fadd(x0, &t0), &fsub(x0, &t0));
    let (_, invsqrt) = sqrt_ratio_m1(&big(1), &fmul(&fmul(&u1, &big(39082)), &fmul(x0, x0)));
    let ratio = non_negative(&fmul(&fmul(&invsqrt, &u1), &SQRT_MINUS_D));
    let u2 = fsub(&fmul(&INVSQRT_MINUS_D, &ratio), &t0);
    let s = non_negative(&fmul(&fmul(&big(39082), &invsqrt), &fmul(x0, &u2)));
    le(&s)
}

fn map_as_rfc_9496(bytes: &[u8]) -> Coordinates {
    let t = int(bytes) % &*P;
    let r = fneg(&fmul(&t, &t));
    let u0 = fmul(&D, &fsub(&r, &big(1)));
    let u1 = fmul(&fadd(&u0, &big(1)), &fsub(&u0, &r));
    let one_minus_two_d = big(78163);
    let (is_square, v) = sqrt_ratio_m1(&one_minus_two_d, &fmul(&fadd(&r, &big(1)), &u1));
    let v_prime = if is_square { v } else { fmul(&t, &v) };
    let sgn = if is_square { big(1) } else { fneg(&big(1)) };
    let s = fmul(&v_prime, &fadd(&r, &big(1)));
    let w0 = fmul(&big(2), &non_negative(&s));
    let w1 = fadd(&fmul(&s, &s), &big(1));
    let w2 = fsub(&fmul(&s, &s), &big(1));
    let w3 = fadd(
        &fmul(
            &fmul(&v_prime, &s),
            &fmul(&fsub(&r, &big(1)), &one_minus_two_d),
        ),
        &sgn,
    );
    (fmul(&w0, &finv(&w1)), fmul(&w2, &finv(&w3)))
}

fn element_derivation_of_rfc_9496(bytes: &[u8; 112]) -> Coordinates {
    add(
        &map_as_rfc_9496(&bytes[..56]),
        &map_as_rfc_9496(&bytes[56..]),
    )
}

fn is_same_element(a: &Coordinates, b: &Coordinates) -> bool {
    fmul(&a.0, &b.1) == fmul(&a.1, &b.0)
}

fn decaf_generator() -> Coordinates {
    add(&generator(), &generator())
}

fn setup_uniform_bytes(rng: &mut ChaCha8Rng) -> Vec<[u8; 112]> {
    let mut zero_first_half = random_bytes::<112>(rng);
    zero_first_half[..56].fill(0);
    let mut zero_second_half = random_bytes::<112>(rng);
    zero_second_half[56..].fill(0);
    let mut equal_halves = random_bytes::<112>(rng);
    equal_halves.copy_within(..56, 56);
    let mut non_canonical_halves = [0; 112];
    non_canonical_halves[..56].copy_from_slice(&le::<56>(&P));
    non_canonical_halves[56..].copy_from_slice(&le::<56>(&(&*P + 1u8)));
    let mut negated_halves = random_bytes::<112>(rng);
    let t = int(&negated_halves[..56]) % &*P;
    negated_halves[56..].copy_from_slice(&le::<56>(&fneg(&t)));
    vec![
        [0; 112],
        [0xff; 112],
        zero_first_half,
        zero_second_half,
        equal_halves,
        non_canonical_halves,
        negated_halves,
        random_bytes(rng),
        random_bytes(rng),
    ]
}

fn setup_elements(rng: &mut ChaCha8Rng) -> Vec<(Coordinates, DecafPoint)> {
    let mut elements = vec![
        (identity(), DecafPoint::IDENTITY),
        (decaf_generator(), DecafPoint::GENERATOR),
    ];
    for bytes in setup_uniform_bytes(rng).iter().skip(6) {
        elements.push((
            element_derivation_of_rfc_9496(bytes),
            DecafPoint::from_uniform_bytes(bytes),
        ));
    }
    elements
}

#[test]
fn the_decaf_reference_is_sound() {
    assert_eq!(fmul(&SQRT_MINUS_D, &SQRT_MINUS_D), big(39081));
    assert!(!SQRT_MINUS_D.bit(0));
    assert_eq!(fmul(&INVSQRT_MINUS_D, &SQRT_MINUS_D), big(1));

    let mut generator = [0x33; 56];
    generator[..28].fill(0x66);
    assert_eq!(encode_as_rfc_9496(&decaf_generator()), generator);
    assert_eq!(DecafPoint::GENERATOR.compress().0, generator);
    assert_eq!(encode_as_rfc_9496(&identity()), [0; 56]);
    assert_eq!(DecafPoint::IDENTITY.compress().0, [0; 56]);
    assert_eq!(CompressedDecaf::IDENTITY.0, [0; 56]);

    let decoded = decode_as_rfc_9496(&generator).unwrap();
    assert!(is_on_curve(&decoded));
    assert!(is_same_element(&decoded, &decaf_generator()));
    let order_two = &points_of_low_order()[1];
    assert_eq!(
        encode_as_rfc_9496(&add(&decaf_generator(), order_two)),
        generator
    );
    assert!(is_same_element(
        &add(&decaf_generator(), order_two),
        &decaf_generator()
    ));
    assert!(!is_same_element(&decaf_generator(), &identity()));
}

#[test]
fn decaf_decoding_matches_rfc_9496() {
    let mut rng = ChaCha8Rng::from_seed([70; 32]);
    let p = &*P;
    let mut inputs: Vec<[u8; 56]> = Vec::new();
    for _ in 0..80 {
        let mut bytes = random_bytes::<56>(&mut rng);
        bytes[0] &= 0xfe;
        inputs.push(bytes);
        inputs.push(random_bytes::<56>(&mut rng));
    }
    for value in [
        big(0),
        big(1),
        big(2),
        p - 1u8,
        p - 2u8,
        p.clone(),
        p + 1u8,
        p + 2u8,
        (BigUint::from(1u8) << 448u32) - 1u8,
        (BigUint::from(1u8) << 448u32) - 2u8,
    ] {
        inputs.push(le(&value));
    }
    for _ in 0..40 {
        let mut low = random_bytes::<28>(&mut rng);
        low[0] &= 0xfe;
        let s = int(&low);
        inputs.push(le(&s));
        inputs.push(le(&(&s + p)));
    }

    let (mut accepted, mut negative, mut non_canonical) = (0, 0, 0);
    for bytes in &inputs {
        let expected = decode_as_rfc_9496(bytes);
        let decoded: Option<DecafPoint> = CompressedDecaf(*bytes).decompress().into();
        assert_eq!(decoded.is_some(), expected.is_some(), "{bytes:02x?}");
        assert_eq!(DecafPoint::try_from(bytes).is_ok(), expected.is_some());
        assert_eq!(DecafPoint::try_from(&bytes[..]).is_ok(), expected.is_some());
        assert_eq!(
            bool::from(DecafPoint::from_bytes(&ByteRepr(*bytes)).is_some()),
            expected.is_some()
        );
        assert_eq!(
            bool::from(DecafPoint::from_bytes_unchecked(&ByteRepr(*bytes)).is_some()),
            expected.is_some()
        );
        let s = int(bytes);
        if s >= *p {
            non_canonical += 1;
            assert!(decoded.is_none());
        }
        let Some(expected) = expected else { continue };
        accepted += 1;
        let decoded = decoded.unwrap();
        assert_eq!(decoded.compress().0, *bytes);
        assert_eq!(encode_as_rfc_9496(&expected), *bytes);
        assert_eq!(<[u8; 56]>::from(decoded), *bytes);
        assert_eq!(decoded.to_bytes().0, *bytes);

        if s != big(0) {
            let negated: [u8; 56] = le(&(p - &s));
            negative += 1;
            assert!(bool::from(CompressedDecaf(negated).decompress().is_none()));
            assert!(decode_as_rfc_9496(&negated).is_none());
        }
    }
    assert!(accepted > 30, "{accepted}");
    assert!(negative > 30, "{negative}");
    assert!(non_canonical > 40, "{non_canonical}");
}

#[test]
fn decaf_element_derivation_matches_rfc_9496() {
    let mut rng = ChaCha8Rng::from_seed([71; 32]);
    for bytes in setup_uniform_bytes(&mut rng) {
        let expected = element_derivation_of_rfc_9496(&bytes);
        assert!(is_on_curve(&expected));
        assert_eq!(
            DecafPoint::from_uniform_bytes(&bytes).compress().0,
            encode_as_rfc_9496(&expected),
            "{bytes:02x?}"
        );
    }
}

#[test]
fn decaf_arithmetic_matches_the_reference() {
    let mut rng = ChaCha8Rng::from_seed([72; 32]);
    let elements = setup_elements(&mut rng);
    let mut equal_pairs = 0;
    for (ra, a) in &elements {
        assert_eq!(a.compress().0, encode_as_rfc_9496(ra));
        assert_eq!((-*a).compress().0, encode_as_rfc_9496(&negate(ra)));
        assert_eq!((-a).compress().0, encode_as_rfc_9496(&negate(ra)));
        assert_eq!(a.double().compress().0, encode_as_rfc_9496(&add(ra, ra)));
        assert_eq!(
            bool::from(a.is_identity()),
            is_same_element(ra, &identity())
        );
        assert_eq!(a.compress().decompress().unwrap(), *a);
        assert!(is_same_element(
            &decode_as_rfc_9496(&a.compress().0).unwrap(),
            ra
        ));

        for (rb, b) in &elements {
            let sum = *a + *b;
            assert_eq!(sum.compress().0, encode_as_rfc_9496(&add(ra, rb)));
            assert_eq!(a + b, sum);
            assert_eq!(*a + b, sum);
            assert_eq!(a + *b, sum);
            let mut assigned = *a;
            assigned += *b;
            assert_eq!(assigned, sum);
            let mut assigned = *a;
            assigned += b;
            assert_eq!(assigned, sum);
            assert_eq!([*a, *b].iter().sum::<DecafPoint>(), sum);
            assert_eq!([*a, *b].into_iter().sum::<DecafPoint>(), sum);

            let difference = *a - *b;
            assert_eq!(
                difference.compress().0,
                encode_as_rfc_9496(&add(ra, &negate(rb)))
            );
            assert_eq!(a - b, difference);
            assert_eq!(*a - b, difference);
            assert_eq!(a - *b, difference);
            let mut assigned = *a;
            assigned -= *b;
            assert_eq!(assigned, difference);
            let mut assigned = *a;
            assigned -= b;
            assert_eq!(assigned, difference);

            let is_equal = is_same_element(ra, rb);
            equal_pairs += usize::from(is_equal);
            assert_eq!(*a == *b, is_equal);
            assert_eq!(bool::from(a.ct_eq(b)), is_equal);
            assert_eq!(a.compress() == b.compress(), is_equal);
            assert_eq!(DecafPoint::conditional_select(a, b, Choice::from(0)), *a);
            assert_eq!(DecafPoint::conditional_select(a, b, Choice::from(1)), *b);
        }
    }
    assert_eq!(equal_pairs, elements.len());
    assert_eq!(
        Vec::<DecafPoint>::new().into_iter().sum::<DecafPoint>(),
        DecafPoint::IDENTITY
    );
    for _ in 0..4 {
        let random = <DecafPoint as Group>::random(&mut rng);
        assert!(!bool::from(random.is_identity()));
        assert!(is_on_curve(
            &decode_as_rfc_9496(&random.compress().0).unwrap()
        ));
    }
}

#[test]
fn decaf_scalar_multiplication_matches_the_reference() {
    let mut rng = ChaCha8Rng::from_seed([73; 32]);
    let scalars = setup_edge_scalars(&mut rng);
    let elements = setup_elements(&mut rng);
    let (ra, a) = &elements[2];
    let of_generator: Vec<Coordinates> =
        scalars.iter().map(|k| mul(k, &decaf_generator())).collect();
    let of_element: Vec<Coordinates> = scalars.iter().map(|k| mul(k, ra)).collect();
    for (i, k) in scalars.iter().enumerate() {
        let scalar = decaf_scalar(k);
        let by_generator = encode_as_rfc_9496(&of_generator[i]);
        assert_eq!(
            (DecafPoint::GENERATOR * scalar).compress().0,
            by_generator,
            "k = {k}"
        );
        assert_eq!(
            DecafPoint::mul_by_generator(&scalar).compress().0,
            by_generator
        );
        assert_eq!(
            <DecafPoint as Group>::mul_by_generator(&scalar)
                .compress()
                .0,
            by_generator
        );
        assert_eq!(
            (*a * scalar).compress().0,
            encode_as_rfc_9496(&of_element[i]),
            "k = {k}"
        );

        let j = (i + 7) % scalars.len();
        let sum = add(&of_generator[i], &of_element[j]);
        assert_eq!(
            DecafPoint::vartime_double_scalar_mul_generator(&scalar, a, &decaf_scalar(&scalars[j]))
                .compress()
                .0,
            encode_as_rfc_9496(&sum)
        );
    }
}

#[test]
fn every_form_of_the_decaf_scalar_multiplication_gives_the_same_element() {
    let mut rng = ChaCha8Rng::from_seed([74; 32]);
    let elements = setup_elements(&mut rng);
    let scalars = [
        big(0),
        big(1),
        big(2),
        &*L - 1u8,
        random_below(&mut rng, &L),
    ];
    for (ra, a) in elements.iter().skip(1).take(2) {
        for k in &scalars {
            let scalar = decaf_scalar(k);
            let product = *a * scalar;
            assert_eq!(
                product.compress().0,
                encode_as_rfc_9496(&mul(k, ra)),
                "k = {k}"
            );

            let expected = product.compress();
            assert_eq!((a * &scalar).compress(), expected);
            assert_eq!((*a * &scalar).compress(), expected);
            assert_eq!((a * scalar).compress(), expected);
            assert_eq!((scalar * *a).compress(), expected);
            assert_eq!((&scalar * a).compress(), expected);
            let mut assigned = *a;
            assigned *= scalar;
            assert_eq!(assigned.compress(), expected);
            let mut assigned = *a;
            assigned *= &scalar;
            assert_eq!(assigned.compress(), expected);
        }
    }
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut rng = ChaCha8Rng::from_seed([80; 32]);
    let scalar = EdwardsScalar::from(0x1234_5678_9abc_def1u64);
    for i in 0..25 {
        let mut e = random_bytes::<57>(&mut rng);
        let mut d = random_bytes::<56>(&mut rng);
        let wide = random_bytes::<112>(&mut rng);
        match i % 5 {
            0 => {}
            1 => {
                e[56] &= 0x80;
                d[0] &= 0xfe;
            }
            2 => {
                e[28..56].fill(0xff);
                e[56] &= 0x80;
                d[28..].fill(0xff);
            }
            3 => {
                e[..28].fill(0xff);
                e[56] &= 0x80;
                d[1..28].fill(0xff);
                d[0] = 0xfe;
            }
            _ => {
                e[..56].fill(0xff);
                d.fill(0xff);
                d[0] = 0xfe;
            }
        }
        let compressed = CompressedEdwardsY(e);
        let _ = compressed.decompress();
        let _ = EdwardsPoint::try_from(&e);
        let _ = EdwardsSubgroupPoint::from_bytes(&ByteRepr(e));
        if let Some(affine) = Option::<AffinePoint>::from(compressed.decompress_unchecked()) {
            let point = affine.to_edwards();
            let sum = point + EdwardsPoint::GENERATOR - point.double();
            let _ = sum.to_montgomery();
            let _ = (-sum).compress();
            let _ = (point * scalar).to_affine();
            let _ = EdwardsSubgroupPoint::from_cleared_cofactor(&point).compress();
        }
        if let Some(element) = Option::<DecafPoint>::from(CompressedDecaf(d).decompress()) {
            let scalar = DecafScalar::from_bytes_mod_order(&d);
            let _ = (element * scalar + element.double() - DecafPoint::GENERATOR).compress();
        }
        let _ = DecafPoint::from_uniform_bytes(&wide).compress();
        let _ = DecafScalar::from_canonical_bytes(&d);
        let _ = EdwardsScalar::from_canonical_bytes(&e);
        let _ = DecafScalar::from_bytes_mod_order_wide(&wide).invert();
        let _ = EdwardsScalar::from_bytes_mod_order(&e).sqrt();
        let _ = DecafScalar::sqrt_ratio(
            &DecafScalar::from_bytes_mod_order(&d),
            &DecafScalar::from_bytes_mod_order_slice(&wide[..7]),
        );
    }
}

#[cfg(feature = "zeroize")]
#[test]
fn zeroized_points_are_the_identity_and_zeroized_scalars_are_zero() {
    use zeroize::Zeroize;

    let mut point = EdwardsPoint::GENERATOR.double();
    point.zeroize();
    assert_eq!(to_reference(&point), identity());
    assert_eq!(
        to_reference(&(point + EdwardsPoint::GENERATOR)),
        generator()
    );

    let mut element = DecafPoint::GENERATOR.double();
    element.zeroize();
    assert_eq!(element.compress().0, [0; 56]);
    assert_eq!(
        (element + DecafPoint::GENERATOR).compress(),
        DecafPoint::GENERATOR.compress()
    );

    let mut scalar = DecafScalar::from(7u8);
    scalar.zeroize();
    assert_eq!(scalar.to_bytes(), [0; 56]);
    let mut scalar = EdwardsScalar::from(7u8);
    scalar.zeroize();
    assert_eq!(scalar.to_bytes_rfc_8032(), [0; 57]);
}
