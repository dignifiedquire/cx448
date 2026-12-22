//! X448 and its public key derivation, on any scalar and any u-coordinate.
#![no_main]

use cx448::{
    hazmat::point::{
        XCoordinate, XPrivateKey, decaf_x448, decaf_x448_derive_public_key, decaf_x448_generate_key,
    },
    x448,
};
use cx448_fuzz::{input::Input, libdecaf};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    let scalar = input.scalar_bytes();
    let base = input.field_bytes();

    let (c, is_nonzero) = libdecaf::x448(&base, &scalar);
    let rust: Option<_> = decaf_x448(&XCoordinate(base), &XPrivateKey::from(scalar)).into();
    assert_eq!(rust.is_some(), is_nonzero, "decaf_x448");
    if let Some(XCoordinate(rust)) = rust {
        assert_eq!(&rust, &c, "decaf_x448");
    }
    // libdecaf writes zeros for a zero result and reports it.
    assert_eq!(&x448::x448_unchecked(scalar, base), &c, "x448_unchecked");
    let checked = x448::x448(scalar, base);
    assert_eq!(checked.is_some(), is_nonzero, "x448");
    assert_eq!(&checked.unwrap_or([0; 56]), &c, "x448");

    let secret = XPrivateKey::from(scalar);
    assert_eq!(
        &decaf_x448_derive_public_key(&secret).0,
        &libdecaf::x448_derive_public_key(&scalar),
        "decaf_x448_derive_public_key"
    );
    assert_eq!(
        &decaf_x448_generate_key(&secret).0,
        &libdecaf::x448_generate_key(&scalar),
        "decaf_x448_generate_key"
    );
});
