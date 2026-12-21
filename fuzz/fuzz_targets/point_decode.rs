//! The Decaf448 and Ed448 decoders, and every encoding of the points they return.
#![no_main]

use cx448::hazmat::point::{EddsaPoint, Identity, Point, decaf_ed448_convert_public_key_to_x448};
use cx448_fuzz::{
    input::Input,
    libdecaf,
    pair::{PointPair, ScalarPair},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    let ser = input.field_bytes();
    let enc = input.eddsa_bytes();
    let scalar = ScalarPair::arbitrary(&mut input);

    for allow_identity in [true, false] {
        if let Some(point) = PointPair::point_decode(&ser, allow_identity) {
            assert_eq!(
                &point.rust.point_encode(),
                &ser,
                "point_encode of a decoded point"
            );
            point.check_encodings();
        }

        let identity = if allow_identity {
            Identity::Allow
        } else {
            Identity::Reject
        };
        let rust: Option<[u8; 56]> = Point::direct_scalarmul(&ser, &scalar.rust, identity).into();
        let (c, is_valid) =
            libdecaf::Point::direct_scalarmul(&ser, &scalar.c, allow_identity, false);
        assert_eq!(rust.is_some(), is_valid, "direct_scalarmul");
        if let Some(rust) = rust {
            assert_eq!(&rust, &c, "direct_scalarmul");
        }
    }

    if let Some(point) = PointPair::point_decode_like_eddsa_and_mul_by_ratio(&enc) {
        point.check_encodings();
    }
    assert_eq!(
        &decaf_ed448_convert_public_key_to_x448(&EddsaPoint(enc)).0,
        &libdecaf::ed448_convert_public_key_to_x448(&enc),
        "decaf_ed448_convert_public_key_to_x448"
    );
});
