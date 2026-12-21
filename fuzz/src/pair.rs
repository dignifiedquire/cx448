//! A value held by cx448 and by libdecaf, so that an operation runs on both.

use cx448::hazmat::{
    elligator::Hint,
    field,
    point::{self, EddsaPoint, Identity, Precomputed},
    scalar,
};

use crate::{input::Input, libdecaf};

/// A field element in both libraries.
#[derive(Clone, Copy, Debug)]
pub struct FieldPair {
    pub rust: field::FieldElement,
    pub c: libdecaf::FieldElement,
}

impl FieldPair {
    pub const fn new(rust: field::FieldElement, c: libdecaf::FieldElement) -> Self {
        Self { rust, c }
    }

    /// Returns the element with the given bytes, reduced or not.
    pub fn deserialize(serial: &[u8; 56]) -> Self {
        let (c, is_canonical) = libdecaf::FieldElement::deserialize(serial);
        let rust = field::FieldElement::deserialize(serial);
        assert_eq!(bool::from(rust.is_some()), is_canonical, "gf_deserialize");
        Self {
            rust: field::FieldElement::deserialize_reduce(serial),
            c,
        }
    }

    /// Panics if the two elements differ after `operation`.
    pub fn check(&self, operation: &str) {
        assert_eq!(&self.rust.serialize(), &self.c.serialize(), "{operation}");
    }
}

/// A scalar in both libraries.
#[derive(Clone, Copy, Debug)]
pub struct ScalarPair {
    pub rust: scalar::Scalar,
    pub c: libdecaf::Scalar,
}

impl ScalarPair {
    pub const fn new(rust: scalar::Scalar, c: libdecaf::Scalar) -> Self {
        Self { rust, c }
    }

    /// Returns a reduced scalar read from `input`.
    pub fn arbitrary(input: &mut Input<'_>) -> Self {
        Self::decode_long(&input.scalar_bytes())
    }

    pub fn decode_long(ser: &[u8]) -> Self {
        let pair = Self {
            rust: scalar::Scalar::decode_long(ser),
            c: libdecaf::Scalar::decode_long(ser),
        };
        pair.check("scalar_decode_long");
        pair
    }

    /// Panics if the two scalars differ after `operation`.
    pub fn check(&self, operation: &str) {
        assert_eq!(&self.rust.encode(), &self.c.encode(), "{operation}");
    }
}

/// A point in both libraries.
#[derive(Clone, Copy, Debug)]
pub struct PointPair {
    pub rust: point::Point,
    pub c: libdecaf::Point,
}

impl PointPair {
    pub const fn new(rust: point::Point, c: libdecaf::Point) -> Self {
        Self { rust, c }
    }

    pub fn identity() -> Self {
        Self::new(point::Point::IDENTITY, libdecaf::Point::identity())
    }

    pub fn base() -> Self {
        Self::new(point::Point::BASE, libdecaf::Point::base())
    }

    /// Returns the point with the given Decaf448 encoding, or none if both libraries reject
    /// it.
    pub fn point_decode(ser: &[u8; 56], allow_identity: bool) -> Option<Self> {
        let identity = if allow_identity {
            Identity::Allow
        } else {
            Identity::Reject
        };
        let rust: Option<_> = point::Point::point_decode(ser, identity).into();
        let (c, is_valid) = libdecaf::Point::point_decode(ser, allow_identity);
        assert_eq!(rust.is_some(), is_valid, "point_decode");
        let pair = Self::new(rust?, c);
        pair.check("point_decode");
        Some(pair)
    }

    /// Returns the point with the given Ed448 encoding, or none if both libraries reject it.
    pub fn point_decode_like_eddsa_and_mul_by_ratio(enc: &[u8; 57]) -> Option<Self> {
        let rust = point::Point::point_decode_like_eddsa_and_mul_by_ratio(&EddsaPoint(*enc));
        let rust: Option<_> = rust.into();
        let (c, is_valid) = libdecaf::Point::point_decode_like_eddsa_and_mul_by_ratio(enc);
        assert_eq!(
            rust.is_some(),
            is_valid,
            "point_decode_like_eddsa_and_mul_by_ratio"
        );
        let pair = Self::new(rust?, c);
        pair.check("point_decode_like_eddsa_and_mul_by_ratio");
        Some(pair)
    }

    pub fn point_from_hash_nonuniform(ser: &[u8; 56]) -> Self {
        let pair = Self::new(
            point::Point::point_from_hash_nonuniform(ser),
            libdecaf::Point::point_from_hash_nonuniform(ser),
        );
        pair.check("point_from_hash_nonuniform");
        pair
    }

    pub fn point_from_hash_uniform(hashed_data: &[u8; 112]) -> Self {
        let pair = Self::new(
            point::Point::point_from_hash_uniform(hashed_data),
            libdecaf::Point::point_from_hash_uniform(hashed_data),
        );
        pair.check("point_from_hash_uniform");
        pair
    }

    pub fn precomputed_base_scalarmul(scalar: &ScalarPair) -> Self {
        let pair = Self::new(
            point::Point::precomputed_scalarmul(&Precomputed::BASE, &scalar.rust),
            libdecaf::Point::base_precomputed_scalarmul(&scalar.c),
        );
        pair.check("precomputed_scalarmul of the generator");
        pair
    }

    pub fn point_debugging_torque(&self) -> Self {
        let pair = Self::new(
            self.rust.point_debugging_torque(),
            self.c.point_debugging_torque(),
        );
        pair.check("point_debugging_torque");
        pair
    }

    pub fn point_debugging_pscale(&self, factor: &[u8; 56]) -> Self {
        let pair = Self::new(
            self.rust.point_debugging_pscale(factor),
            self.c.point_debugging_pscale(factor),
        );
        pair.check("point_debugging_pscale");
        pair
    }

    /// Returns a point read from `input`: the generator, the identity, a decoded point, the
    /// image of a hash or a multiple of the generator, in any of its representations.
    pub fn arbitrary(input: &mut Input<'_>) -> Self {
        let choice = input.byte();
        let pair = match choice % 8 {
            0 => Self::base(),
            1 => Self::identity(),
            2 => Self::point_decode(&input.field_bytes(), true).unwrap_or_else(Self::identity),
            3 => Self::point_decode_like_eddsa_and_mul_by_ratio(&input.eddsa_bytes())
                .unwrap_or_else(Self::identity),
            4 => Self::point_from_hash_nonuniform(&input.field_bytes()),
            5 => {
                let mut hashed_data = [0; 112];
                hashed_data[..56].copy_from_slice(&input.field_bytes());
                hashed_data[56..].copy_from_slice(&input.field_bytes());
                Self::point_from_hash_uniform(&hashed_data)
            }
            _ => Self::precomputed_base_scalarmul(&ScalarPair::arbitrary(input)),
        };
        let pair = if choice & 0x40 == 0 {
            pair
        } else {
            pair.point_debugging_torque()
        };
        if choice & 0x80 == 0 {
            pair
        } else {
            pair.point_debugging_pscale(&input.field_bytes())
        }
    }

    /// Panics if the two points differ after `operation`, in validity or in any encoding.
    pub fn check(&self, operation: &str) {
        assert_eq!(
            bool::from(self.rust.point_valid()),
            self.c.point_valid(),
            "{operation}"
        );
        assert_eq!(
            &self.rust.point_encode(),
            &self.c.point_encode(),
            "{operation}"
        );
    }

    /// Panics if the two points differ in an encoding or in an Elligator preimage.
    pub fn check_encodings(&self) {
        self.check("point_encode");
        assert_eq!(
            &self.rust.point_mul_by_ratio_and_encode_like_eddsa().0,
            &self.c.point_mul_by_ratio_and_encode_like_eddsa(),
            "point_mul_by_ratio_and_encode_like_eddsa"
        );
        assert_eq!(
            &self.rust.point_mul_by_ratio_and_encode_like_x448().0,
            &self.c.point_mul_by_ratio_and_encode_like_x448(),
            "point_mul_by_ratio_and_encode_like_x448"
        );
        for toggles in 0..4u8 {
            let (toggle_s, toggle_altx) = (toggles & 1 == 1, toggles & 2 == 2);
            let (s, inv_el_sum, inv_el_m1) = self
                .rust
                .deisogenize(u8::from(toggle_s).into(), u8::from(toggle_altx).into());
            let c = self.c.deisogenize(toggle_s, toggle_altx);
            assert_eq!(&s.serialize(), &c[0], "deisogenize s");
            assert_eq!(&inv_el_sum.serialize(), &c[1], "deisogenize inv_el_sum");
            assert_eq!(&inv_el_m1.serialize(), &c[2], "deisogenize inv_el_m1");
        }
    }

    /// Panics if the two libraries invert the Elligator map differently on this point, for any
    /// hint.
    pub fn check_elligator_inverses(&self, second_half: &[u8; 56]) {
        // libdecaf ignores bit 3 of its hint for a curve of cofactor four.
        for which in 0..16u32 {
            let hint = Hint::ALL[which as usize & 7];
            let (c, is_found) = self.c.invert_elligator_nonuniform(which);
            let rust: Option<[u8; 56]> = self.rust.invert_elligator_nonuniform(hint).into();
            assert_eq!(rust.is_some(), is_found, "invert_elligator_nonuniform");
            if let Some(rust) = rust {
                assert_eq!(&rust, &c, "invert_elligator_nonuniform");
                let image = point::Point::point_from_hash_nonuniform(&rust);
                assert!(
                    bool::from(image.point_eq(&self.rust)),
                    "point_from_hash_nonuniform does not return the point that {rust:02x?} came from"
                );
            }

            let (c, is_found) = self.c.invert_elligator_uniform(second_half, which);
            let rust: Option<[u8; 56]> =
                self.rust.invert_elligator_uniform(second_half, hint).into();
            assert_eq!(rust.is_some(), is_found, "invert_elligator_uniform");
            if let Some(rust) = rust {
                assert_eq!(&rust, &c, "invert_elligator_uniform");
            }
        }
    }
}
