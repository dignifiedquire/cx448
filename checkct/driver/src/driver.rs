use core::hint::black_box;

use checkct_macros::checkct;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use cx448::hazmat::field::avx2::{Avx2, FieldElementX4, LadderScratch};
use cx448::{
    EdwardsPoint, SigningKey,
    decaf::DecafScalar,
    edwards::{CompressedEdwardsY, EdwardsScalar, EdwardsSubgroupPoint},
    ff::Field,
    hazmat::{
        eddsa::{
            Keypair, Mode, PrivateKey, decaf_ed448_convert_private_key_to_x448,
            decaf_ed448_derive_public_key,
        },
        elligator::Hint,
        field::FieldElement,
        point::{
            DECAF_X448_BASE_POINT, Identity, Point, Precomputed, XCoordinate, XPrivateKey,
            decaf_x448, decaf_x448_derive_public_key,
        },
        scalar::Scalar,
    },
    x448::{self, PublicKey, StaticSecret},
};

use crate::rng::{PrivateRng, PublicRng};

fn secret_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    PrivateRng.fill_bytes(&mut bytes);
    bytes
}

fn public_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    PublicRng.fill_bytes(&mut bytes);
    bytes
}

fn secret_field_element() -> FieldElement {
    FieldElement::deserialize_reduce(&secret_bytes())
}

/// Returns four secret field elements side by side, or none without AVX2.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn secret_field_elements() -> Option<FieldElementX4> {
    let elements = [
        secret_field_element(),
        secret_field_element(),
        secret_field_element(),
        secret_field_element(),
    ];
    Avx2::detect().map(|avx2| FieldElementX4::new(&elements, avx2))
}

/// Returns 0, 0, 1 and a secret `x_1` side by side, the base of a ladder step, or none without
/// AVX2.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn secret_ladder_base() -> Option<FieldElementX4> {
    let elements = [
        FieldElement::ZERO,
        FieldElement::ZERO,
        FieldElement::ONE,
        secret_field_element(),
    ];
    Avx2::detect().map(|avx2| FieldElementX4::new(&elements, avx2))
}

fn secret_scalar() -> Scalar {
    Scalar::decode_long(&secret_bytes::<56>())
}

/// Returns a secret point, doubled so that all four coordinates depend on the secret.
fn secret_point() -> Point {
    Point::point_from_hash_nonuniform(&secret_bytes()).point_double()
}

fn public_point() -> Point {
    Point::point_from_hash_nonuniform(&public_bytes())
}

fn secret_edwards_scalar() -> EdwardsScalar {
    EdwardsScalar::from_bytes_mod_order_slice(&secret_bytes::<114>())
}

/// Returns a secret point of Ed448, a secret multiple of the generator.
fn secret_edwards_point() -> EdwardsPoint {
    EdwardsPoint::GENERATOR * secret_edwards_scalar()
}

macro_rules! probe {
    ($name:ident, $body:expr) => {
        #[checkct]
        pub fn $name() {
            // Generated BINSEC scripts reference both RNG hooks.
            black_box(PublicRng.next_u32());
            let _ = black_box($body);
        }
    };
}

probe!(
    field_add,
    secret_field_element().add(&secret_field_element())
);
probe!(
    field_sub,
    secret_field_element().sub(&secret_field_element())
);
probe!(
    field_mul,
    secret_field_element().mul(&secret_field_element())
);
probe!(field_sqr, secret_field_element().sqr());
probe!(field_mulw, secret_field_element().mulw::<{ -39081 }>());
probe!(field_isr, secret_field_element().isr());
probe!(field_invert, secret_field_element().invert());
probe!(field_eq, secret_field_element().eq(&secret_field_element()));
probe!(field_lobit, secret_field_element().lobit());
probe!(field_serialize, secret_field_element().serialize());
probe!(
    field_deserialize,
    FieldElement::deserialize(&secret_bytes())
);
probe!(
    field_cond_neg,
    secret_field_element().cond_neg(secret_field_element().lobit())
);

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
probe!(
    field_x4_ladder_step,
    secret_field_elements()
        .zip(secret_ladder_base())
        .zip(Avx2::detect().map(LadderScratch::new))
        .map(|((mut state, base), mut scratch)| {
            state.ladder_step(&base, &mut scratch);
            state
        })
);
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
probe!(
    field_x4_cond_swap_pairs,
    secret_field_elements().map(|mut a| {
        a.cond_swap_pairs(secret_field_element().lobit());
        a
    })
);

probe!(scalar_add, secret_scalar().add(&secret_scalar()));
probe!(scalar_sub, secret_scalar().sub(&secret_scalar()));
probe!(scalar_mul, secret_scalar().mul(&secret_scalar()));
probe!(scalar_halve, secret_scalar().halve());
probe!(scalar_invert, secret_scalar().invert());
probe!(scalar_eq, secret_scalar().eq(&secret_scalar()));
probe!(scalar_decode, Scalar::decode(&secret_bytes()));
probe!(
    scalar_decode_long,
    Scalar::decode_long(&secret_bytes::<114>())
);
probe!(scalar_encode, secret_scalar().encode());

probe!(point_add, secret_point().point_add(&secret_point()));
probe!(point_sub, secret_point().point_sub(&secret_point()));
probe!(point_double, secret_point().point_double());
probe!(point_negate, secret_point().point_negate());
probe!(point_eq, secret_point().point_eq(&secret_point()));
probe!(point_encode, secret_point().point_encode());
probe!(
    point_decode,
    Point::point_decode(&secret_bytes(), Identity::Allow)
);
probe!(
    point_scalarmul,
    public_point().point_scalarmul(&secret_scalar())
);
probe!(
    point_scalarmul_secret_point,
    secret_point().point_scalarmul(&secret_scalar())
);
probe!(
    point_double_scalarmul,
    public_point().point_double_scalarmul(&secret_scalar(), &public_point(), &secret_scalar())
);
probe!(
    point_dual_scalarmul,
    public_point().point_dual_scalarmul(&secret_scalar(), &secret_scalar())
);
probe!(
    precomputed_scalarmul,
    Point::precomputed_scalarmul(&Precomputed::BASE, &secret_scalar())
);
probe!(
    point_encode_like_eddsa,
    secret_point().point_mul_by_ratio_and_encode_like_eddsa()
);
probe!(
    point_encode_like_x448,
    secret_point().point_mul_by_ratio_and_encode_like_x448()
);
probe!(
    point_from_hash_nonuniform,
    Point::point_from_hash_nonuniform(&secret_bytes())
);
probe!(
    point_from_hash_uniform,
    Point::point_from_hash_uniform(&secret_bytes())
);
probe!(
    invert_elligator_nonuniform,
    secret_point().invert_elligator_nonuniform(Hint::ALL[(PublicRng.next_u32() & 7) as usize])
);
probe!(
    direct_scalarmul,
    Point::direct_scalarmul(&public_bytes(), &secret_scalar(), Identity::Allow)
);

probe!(
    x448,
    decaf_x448(
        &XCoordinate(public_bytes()),
        &XPrivateKey::from(secret_bytes())
    )
);
probe!(
    x448_base,
    decaf_x448(&DECAF_X448_BASE_POINT, &XPrivateKey::from(secret_bytes()))
);
probe!(
    x448_derive_public_key,
    decaf_x448_derive_public_key(&XPrivateKey::from(secret_bytes()))
);

probe!(
    ed448_derive_public_key,
    decaf_ed448_derive_public_key(&PrivateKey::from(secret_bytes()))
);
probe!(
    ed448_convert_private_key_to_x448,
    decaf_ed448_convert_private_key_to_x448(&PrivateKey::from(secret_bytes()))
);
probe!(
    ed448_keypair_sign,
    Keypair::decaf_ed448_derive_keypair(&PrivateKey::from(secret_bytes()))
        .decaf_ed448_keypair_sign(&public_bytes::<32>(), Mode::Ed448, &[])
);
probe!(
    ed448_keypair_sign_prehashed_with_context,
    Keypair::decaf_ed448_derive_keypair(&PrivateKey::from(secret_bytes()))
        .decaf_ed448_keypair_sign(&public_bytes::<64>(), Mode::Ed448ph, &public_bytes::<8>())
);

probe!(
    x448_unchecked,
    x448::x448_unchecked(secret_bytes(), public_bytes())
);
probe!(
    x448_public_key,
    PublicKey::from(&StaticSecret::from(secret_bytes()))
);
probe!(
    x448_diffie_hellman,
    PublicKey::from_bytes_unchecked(&public_bytes::<56>())
        .map(|public_key| StaticSecret::from(secret_bytes()).diffie_hellman(&public_key))
);
probe!(
    x448_was_contributory,
    PublicKey::from_bytes_unchecked(&public_bytes::<56>()).map(|public_key| {
        StaticSecret::from(secret_bytes())
            .diffie_hellman(&public_key)
            .was_contributory()
    })
);

probe!(
    ed448_signing_key_from_bytes,
    SigningKey::from_bytes(&secret_bytes())
);
probe!(
    ed448_signing_key_sign_raw,
    SigningKey::from_bytes(&secret_bytes()).sign_raw(&public_bytes::<32>())
);
probe!(
    ed448_signing_key_sign_ctx,
    SigningKey::from_bytes(&secret_bytes()).sign_ctx(&public_bytes::<8>(), &public_bytes::<32>())
);
probe!(
    ed448_signing_key_sign_prehashed_bytes,
    SigningKey::from_bytes(&secret_bytes())
        .sign_prehashed_bytes(&public_bytes::<8>(), &public_bytes())
);
probe!(
    ed448_signing_key_eq,
    SigningKey::from_bytes(&secret_bytes()) == SigningKey::from_bytes(&secret_bytes())
);

probe!(
    edwards_mul,
    EdwardsPoint::GENERATOR * secret_edwards_scalar()
);
probe!(edwards_add_double_and_compress, {
    let p = secret_edwards_point();
    (p + p.double()).compress()
});
probe!(
    edwards_decompress_unchecked,
    CompressedEdwardsY(secret_bytes()).decompress_unchecked()
);
probe!(
    edwards_is_torsion_free,
    secret_edwards_point().is_torsion_free()
);
probe!(
    edwards_subgroup_point_new,
    EdwardsSubgroupPoint::new(secret_edwards_point())
);
probe!(
    scalar_sqrt,
    DecafScalar::from_bytes_mod_order_slice(&secret_bytes::<112>()).sqrt()
);
