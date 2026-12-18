//! Benchmarks of the field, the scalars, the points and the whole operations.

#![allow(missing_docs, reason = "benchmarks")]
#![allow(clippy::unwrap_used, reason = "benchmarks")]

use core::{array, hint::black_box};

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use cx448::{
    eddsa::{Keypair, Mode, PrivateKey, decaf_ed448_derive_public_key, decaf_ed448_verify},
    field::FieldElement,
    point::{
        DECAF_X448_BASE_POINT, Identity, Point, Precomputed, XPrivateKey, decaf_x448,
        decaf_x448_derive_public_key,
    },
    scalar::Scalar,
};

/// Returns bytes that differ for each `seed`.
fn bytes<const N: usize>(seed: u8) -> [u8; N] {
    let mut state = u64::from(seed).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    array::from_fn(|_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.to_le_bytes()[0]
    })
}

fn field(c: &mut Criterion) {
    let a = FieldElement::deserialize_reduce(&bytes(1));
    let b = FieldElement::deserialize_reduce(&bytes(2));
    let mut group = c.benchmark_group("field");
    group.bench_function("mul", |bench| {
        let mut x = a;
        bench.iter(|| {
            x = black_box(x).mul(&b);
            x
        });
    });
    group.bench_function("sqr", |bench| {
        let mut x = a;
        bench.iter(|| {
            x = black_box(x).sqr();
            x
        });
    });
    group.bench_function("add and sub", |bench| {
        let mut x = a;
        bench.iter(|| {
            x = black_box(x).add(&b).sub(&a);
            x
        });
    });
    group.bench_function("invert", |bench| {
        let mut x = a;
        bench.iter(|| {
            x = black_box(x).invert();
            x
        });
    });
    group.bench_function("invert, Fermat chain", |bench| {
        let mut x = a;
        bench.iter(|| {
            let y = black_box(x);
            x = y.sqr().isr().root.sqr().mul(&y);
            x
        });
    });
    group.finish();
}

#[cfg(target_arch = "x86_64")]
fn field_x4(c: &mut Criterion) {
    use cx448::field::avx2::{Avx2, FieldElementX4};
    use subtle::Choice;

    let Some(avx2) = Avx2::detect() else {
        eprintln!("field x4: skipped, the processor has no AVX2");
        return;
    };
    let a = [30, 31, 32, 33].map(|seed| FieldElement::deserialize_reduce(&bytes(seed)));
    let b = [40, 41, 42, 43].map(|seed| FieldElement::deserialize_reduce(&bytes(seed)));
    let (a4, b4) = (FieldElementX4::new(&a, avx2), FieldElementX4::new(&b, avx2));
    let mut group = c.benchmark_group("field x4");
    group.bench_function("copy, four-way", |bench| {
        let mut x = a4;
        bench.iter(|| {
            x = black_box(x);
            x
        });
    });
    group.bench_function("copy, four scalar", |bench| {
        let mut x = a;
        bench.iter(|| {
            x = array::from_fn(|k| black_box(x[k]));
            x
        });
    });
    group.bench_function("mul, four-way", |bench| {
        let mut x = a4;
        bench.iter(|| {
            x = black_box(x).mul(&b4);
            x
        });
    });
    group.bench_function("mul, four scalar", |bench| {
        let mut x = a;
        bench.iter(|| {
            x = array::from_fn(|k| black_box(x[k]).mul(&b[k]));
            x
        });
    });
    group.bench_function("sqr, four-way", |bench| {
        let mut x = a4;
        bench.iter(|| {
            x = black_box(x).sqr();
            x
        });
    });
    group.bench_function("sqr, four scalar", |bench| {
        let mut x = a;
        bench.iter(|| {
            x = array::from_fn(|k| black_box(x[k]).sqr());
            x
        });
    });
    group.bench_function("sqrn 100, four-way", |bench| {
        let mut x = a4;
        bench.iter(|| {
            x = black_box(x).sqrn(100);
            x
        });
    });
    group.bench_function("sqrn 100, four scalar", |bench| {
        let mut x = a;
        bench.iter(|| {
            x = array::from_fn(|k| black_box(x[k]).sqrn(100));
            x
        });
    });
    group.bench_function("add_nr and sub_nr, four-way", |bench| {
        let mut x = a4;
        bench.iter(|| {
            x = black_box(x).add_nr(&b4).sub_nr(&a4);
            x
        });
    });
    group.bench_function("add_nr and sub_nr, four scalar", |bench| {
        let mut x = a;
        bench.iter(|| {
            x = array::from_fn(|k| black_box(x[k]).add_nr(&b[k]).sub_nr(&a[k]));
            x
        });
    });
    group.bench_function("cond_swap_pairs", |bench| {
        let mut x = a4;
        let mut bit = 0;
        bench.iter(|| {
            bit ^= 1;
            x.cond_swap_pairs(Choice::from(black_box(bit)));
            x
        });
    });
    let (zero, one) = (FieldElement::ZERO, FieldElement::ONE);
    let base = FieldElementX4::new(&[zero, zero, one, b[3]], avx2);
    group.bench_function("ladder step, four-way", |bench| {
        let mut x = a4;
        bench.iter(|| {
            x = black_box(x).ladder_step(&base);
            x
        });
    });
    group.bench_function("swap and ladder step, four-way", |bench| {
        let mut x = a4;
        let mut bit = 0;
        bench.iter(|| {
            bit ^= 1;
            x.cond_swap_pairs(Choice::from(black_box(bit)));
            x = black_box(x).ladder_step(&base);
            x
        });
    });
    group.finish();
}

#[cfg(not(target_arch = "x86_64"))]
fn field_x4(_: &mut Criterion) {}

fn scalar(c: &mut Criterion) {
    let a = Scalar::decode_long(&bytes::<56>(3));
    let b = Scalar::decode_long(&bytes::<56>(4));
    let mut group = c.benchmark_group("scalar");
    group.bench_function("mul", |bench| {
        let mut x = a;
        bench.iter(|| {
            x = black_box(x).mul(&b);
            x
        });
    });
    group.bench_function("decode_long, 114 bytes", |bench| {
        let wide = bytes::<114>(5);
        bench.iter(|| Scalar::decode_long(black_box(&wide)));
    });
    group.bench_function("invert", |bench| {
        bench.iter(|| black_box(a).invert());
    });
    group.finish();
}

fn point(c: &mut Criterion) {
    let a = Scalar::decode_long(&bytes::<56>(6));
    let b = Scalar::decode_long(&bytes::<56>(7));
    let p = Point::BASE.point_scalarmul(&a);
    let q = Point::BASE.point_scalarmul(&b);
    let mut group = c.benchmark_group("point");
    group.bench_function("add", |bench| {
        let mut x = p;
        bench.iter(|| {
            x = black_box(x).point_add(&q);
            x
        });
    });
    group.bench_function("double", |bench| {
        let mut x = p;
        bench.iter(|| {
            x = black_box(x).point_double();
            x
        });
    });
    group.bench_function("scalarmul", |bench| {
        bench.iter(|| black_box(p).point_scalarmul(&a));
    });
    group.bench_function("precomputed_scalarmul", |bench| {
        bench.iter(|| Point::precomputed_scalarmul(&Precomputed::BASE, black_box(&a)));
    });
    group.bench_function("base_double_scalarmul_non_secret", |bench| {
        bench.iter(|| Point::base_double_scalarmul_non_secret(black_box(&a), &p, &b));
    });
    group.bench_function("encode", |bench| {
        bench.iter(|| black_box(p).point_encode());
    });
    group.bench_function("decode", |bench| {
        let encoded = p.point_encode();
        bench.iter(|| Point::point_decode(black_box(&encoded), Identity::Reject));
    });
    group.bench_function("from_hash_uniform", |bench| {
        let hashed = bytes::<112>(8);
        bench.iter(|| Point::point_from_hash_uniform(black_box(&hashed)));
    });
    group.finish();
}

fn x448(c: &mut Criterion) {
    let scalar = XPrivateKey(bytes(9));
    let peer = decaf_x448_derive_public_key(&XPrivateKey(bytes(10)));
    let mut group = c.benchmark_group("x448");
    group.bench_function("shared secret", |bench| {
        bench.iter(|| decaf_x448(black_box(&peer), black_box(&scalar)));
    });
    group.bench_function("public key", |bench| {
        bench.iter(|| decaf_x448_derive_public_key(black_box(&scalar)));
    });
    group.bench_function("public key, ladder", |bench| {
        bench.iter(|| decaf_x448(&DECAF_X448_BASE_POINT, black_box(&scalar)));
    });
    group.finish();
}

fn ed448(c: &mut Criterion) {
    let message = bytes::<64>(11);
    let keys = [
        12u8, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    ]
    .map(|seed| PrivateKey(bytes(seed)));
    let keypairs = keys.each_ref().map(Keypair::decaf_ed448_derive_keypair);
    let signed = keypairs.each_ref().map(|keypair| {
        let signature = keypair
            .decaf_ed448_keypair_sign(&message, Mode::Ed448, b"")
            .unwrap();
        (keypair.decaf_ed448_keypair_extract_public_key(), signature)
    });

    let mut group = c.benchmark_group("ed448");
    group.bench_function("public key", |bench| {
        bench.iter(|| decaf_ed448_derive_public_key(black_box(&keys[0])));
    });
    group.bench_function("sign", |bench| {
        bench.iter(|| keypairs[0].decaf_ed448_keypair_sign(black_box(&message), Mode::Ed448, b""));
    });
    // Verification takes a time that depends on its inputs, so it walks several signatures.
    group.bench_function("verify", |bench| {
        let mut i = 0;
        bench.iter_batched(
            || {
                i = (i + 1) % signed.len();
                signed[i]
            },
            |(public_key, signature)| {
                decaf_ed448_verify(&signature, &public_key, &message, Mode::Ed448, b"")
            },
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

criterion_group!(benches, field, field_x4, scalar, point, x448, ed448);
criterion_main!(benches);
