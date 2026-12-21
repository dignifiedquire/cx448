//! libdecaf as the build script compiles it, behind the function names of cx448.
#![allow(
    clippy::should_implement_trait,
    reason = "the methods keep the names of cx448"
)]

use std::ffi::c_int;

#[cfg(not(target_pointer_width = "64"))]
compile_error!("the declarations below assume the 64-bit words of libdecaf");

/// The bytes of a serialized field element, a scalar or a Decaf448 point.
pub const SER_BYTES: usize = 56;

/// The bytes of an Ed448 key or of a half of a signature.
pub const EDDSA_BYTES: usize = 57;

/// The value of `DECAF_SUCCESS`.
const SUCCESS: c_int = -1;

// SAFETY: Each function reads and writes only through its arguments. `shim.c` asserts the
// layout of the structs, and a reference to an array is the pointer C takes. An output is a
// `&mut`, so it cannot alias an input declared `restrict`. A function marked `safe` takes no
// length and no raw pointer.
unsafe extern "C" {
    static decaf_448_point_base: Point;
    static decaf_448_point_identity: Point;
    static decaf_448_precomputed_base: *const PrecomputedTable;

    safe fn gf_448_strong_reduce(inout: &mut FieldElement);
    safe fn gf_448_add(out: &mut FieldElement, a: &FieldElement, b: &FieldElement);
    safe fn gf_448_sub(out: &mut FieldElement, a: &FieldElement, b: &FieldElement);
    safe fn gf_448_mul(out: &mut FieldElement, a: &FieldElement, b: &FieldElement);
    safe fn gf_448_mulw_unsigned(out: &mut FieldElement, a: &FieldElement, b: u32);
    safe fn gf_448_sqr(out: &mut FieldElement, a: &FieldElement);
    safe fn gf_448_isr(a: &mut FieldElement, x: &FieldElement) -> u64;
    safe fn gf_448_eq(x: &FieldElement, y: &FieldElement) -> u64;
    safe fn gf_448_lobit(x: &FieldElement) -> u64;
    safe fn gf_448_serialize(serial: &mut [u8; SER_BYTES], x: &FieldElement);
    safe fn gf_448_deserialize(x: &mut FieldElement, serial: &[u8; SER_BYTES], hi_nmask: u8)
    -> u64;
    safe fn shim_gf_sqrn(out: &mut FieldElement, x: &FieldElement, n: c_int);
    safe fn shim_gf_add_nr(out: &mut FieldElement, a: &FieldElement, b: &FieldElement);
    safe fn shim_gf_sub_nr(out: &mut FieldElement, a: &FieldElement, b: &FieldElement);
    safe fn shim_gf_subx_nr(out: &mut FieldElement, a: &FieldElement, b: &FieldElement, amt: c_int);
    safe fn shim_gf_mulw(out: &mut FieldElement, a: &FieldElement, w: i32);
    safe fn shim_gf_cond_sel(out: &mut FieldElement, y: &FieldElement, z: &FieldElement, is_z: u64);
    safe fn shim_gf_cond_neg(x: &mut FieldElement, neg: u64);
    safe fn shim_gf_cond_swap(x: &mut FieldElement, y: &mut FieldElement, swap: u64);
    safe fn shim_gf_mul_qnr(out: &mut FieldElement, x: &FieldElement);
    safe fn shim_gf_div_qnr(out: &mut FieldElement, x: &FieldElement);
    safe fn shim_gf_weak_reduce(x: &mut FieldElement);
    safe fn shim_gf_invert(y: &mut FieldElement, x: &FieldElement);

    safe fn decaf_448_scalar_decode(out: &mut Scalar, ser: &[u8; SER_BYTES]) -> c_int;
    fn decaf_448_scalar_decode_long(out: &mut Scalar, ser: *const u8, ser_len: usize);
    safe fn decaf_448_scalar_encode(ser: &mut [u8; SER_BYTES], s: &Scalar);
    safe fn decaf_448_scalar_add(out: &mut Scalar, a: &Scalar, b: &Scalar);
    safe fn decaf_448_scalar_sub(out: &mut Scalar, a: &Scalar, b: &Scalar);
    safe fn decaf_448_scalar_mul(out: &mut Scalar, a: &Scalar, b: &Scalar);
    safe fn decaf_448_scalar_halve(out: &mut Scalar, a: &Scalar);
    safe fn decaf_448_scalar_invert(out: &mut Scalar, a: &Scalar) -> c_int;
    safe fn decaf_448_scalar_set_unsigned(out: &mut Scalar, a: u64);
    safe fn decaf_448_scalar_eq(a: &Scalar, b: &Scalar) -> u64;
    safe fn decaf_448_scalar_cond_sel(out: &mut Scalar, a: &Scalar, b: &Scalar, pick_b: u64);

    safe fn decaf_448_deisogenize(
        s: &mut FieldElement,
        inv_el_sum: &mut FieldElement,
        inv_el_m1: &mut FieldElement,
        p: &Point,
        toggle_s: u64,
        toggle_altx: u64,
        toggle_rotation: u64,
    );
    safe fn decaf_448_point_encode(ser: &mut [u8; SER_BYTES], pt: &Point);
    safe fn decaf_448_point_decode(
        pt: &mut Point,
        ser: &[u8; SER_BYTES],
        allow_identity: u64,
    ) -> c_int;
    safe fn decaf_448_point_eq(a: &Point, b: &Point) -> u64;
    safe fn decaf_448_point_valid(to_test: &Point) -> u64;
    safe fn decaf_448_point_add(sum: &mut Point, a: &Point, b: &Point);
    safe fn decaf_448_point_sub(diff: &mut Point, a: &Point, b: &Point);
    safe fn decaf_448_point_double(two_a: &mut Point, a: &Point);
    safe fn decaf_448_point_negate(nega: &mut Point, a: &Point);
    safe fn decaf_448_point_scalarmul(scaled: &mut Point, base: &Point, scalar: &Scalar);
    safe fn decaf_448_direct_scalarmul(
        scaled: &mut [u8; SER_BYTES],
        base: &[u8; SER_BYTES],
        scalar: &Scalar,
        allow_identity: u64,
        short_circuit: u64,
    ) -> c_int;
    safe fn decaf_448_point_double_scalarmul(
        combo: &mut Point,
        base1: &Point,
        scalar1: &Scalar,
        base2: &Point,
        scalar2: &Scalar,
    );
    safe fn decaf_448_point_dual_scalarmul(
        a1: &mut Point,
        a2: &mut Point,
        base1: &Point,
        scalar1: &Scalar,
        scalar2: &Scalar,
    );
    fn decaf_448_precomputed_scalarmul(
        scaled: &mut Point,
        base: *const PrecomputedTable,
        scalar: &Scalar,
    );
    safe fn shim_precomputed_scalarmul(scaled: &mut Point, base: &Point, scalar: &Scalar);
    safe fn decaf_448_base_double_scalarmul_non_secret(
        combo: &mut Point,
        scalar1: &Scalar,
        base2: &Point,
        scalar2: &Scalar,
    );
    safe fn decaf_448_point_cond_sel(out: &mut Point, a: &Point, b: &Point, pick_b: u64);
    safe fn decaf_448_point_debugging_torque(q: &mut Point, p: &Point);
    safe fn decaf_448_point_debugging_pscale(q: &mut Point, p: &Point, factor: &[u8; SER_BYTES]);
    safe fn decaf_448_point_mul_by_ratio_and_encode_like_eddsa(
        enc: &mut [u8; EDDSA_BYTES],
        p: &Point,
    );
    safe fn decaf_448_point_decode_like_eddsa_and_mul_by_ratio(
        p: &mut Point,
        enc: &[u8; EDDSA_BYTES],
    ) -> c_int;
    safe fn decaf_448_point_mul_by_ratio_and_encode_like_x448(out: &mut [u8; SER_BYTES], p: &Point);
    safe fn decaf_448_point_from_hash_nonuniform(pt: &mut Point, hashed_data: &[u8; SER_BYTES]);
    safe fn decaf_448_point_from_hash_uniform(pt: &mut Point, hashed_data: &[u8; 2 * SER_BYTES]);
    safe fn decaf_448_invert_elligator_nonuniform(
        recovered_hash: &mut [u8; SER_BYTES],
        pt: &Point,
        which: u32,
    ) -> c_int;
    safe fn decaf_448_invert_elligator_uniform(
        recovered_hash: &mut [u8; 2 * SER_BYTES],
        pt: &Point,
        which: u32,
    ) -> c_int;

    safe fn decaf_x448(
        shared: &mut [u8; SER_BYTES],
        base: &[u8; SER_BYTES],
        scalar: &[u8; SER_BYTES],
    ) -> c_int;
    safe fn decaf_x448_generate_key(out: &mut [u8; SER_BYTES], scalar: &[u8; SER_BYTES]);
    safe fn decaf_x448_derive_public_key(out: &mut [u8; SER_BYTES], scalar: &[u8; SER_BYTES]);

    safe fn decaf_ed448_derive_public_key(
        pubkey: &mut [u8; EDDSA_BYTES],
        privkey: &[u8; EDDSA_BYTES],
    );
    safe fn decaf_ed448_derive_keypair(keypair: &mut Keypair, privkey: &[u8; EDDSA_BYTES]);
    safe fn decaf_ed448_keypair_extract_public_key(
        pubkey: &mut [u8; EDDSA_BYTES],
        keypair: &Keypair,
    );
    safe fn decaf_ed448_keypair_extract_private_key(
        privkey: &mut [u8; EDDSA_BYTES],
        keypair: &Keypair,
    );
    fn decaf_ed448_sign(
        signature: &mut [u8; 2 * EDDSA_BYTES],
        privkey: &[u8; EDDSA_BYTES],
        pubkey: &[u8; EDDSA_BYTES],
        message: *const u8,
        message_len: usize,
        prehashed: u8,
        context: *const u8,
        context_len: u8,
    );
    fn decaf_ed448_keypair_sign(
        signature: &mut [u8; 2 * EDDSA_BYTES],
        keypair: &Keypair,
        message: *const u8,
        message_len: usize,
        prehashed: u8,
        context: *const u8,
        context_len: u8,
    );
    fn shim_ed448_keypair_sign_prehash(
        signature: &mut [u8; 2 * EDDSA_BYTES],
        keypair: &Keypair,
        message: *const u8,
        message_len: usize,
        context: *const u8,
        context_len: u8,
    );
    fn decaf_ed448_verify(
        signature: &[u8; 2 * EDDSA_BYTES],
        pubkey: &[u8; EDDSA_BYTES],
        message: *const u8,
        message_len: usize,
        prehashed: u8,
        context: *const u8,
        context_len: u8,
    ) -> c_int;
    fn shim_ed448_verify_prehash(
        signature: &[u8; 2 * EDDSA_BYTES],
        pubkey: &[u8; EDDSA_BYTES],
        message: *const u8,
        message_len: usize,
        context: *const u8,
        context_len: u8,
    ) -> c_int;
    safe fn decaf_ed448_convert_public_key_to_x448(x: &mut [u8; SER_BYTES], ed: &[u8; EDDSA_BYTES]);
    safe fn decaf_ed448_convert_private_key_to_x448(
        x: &mut [u8; SER_BYTES],
        ed: &[u8; EDDSA_BYTES],
    );
}

/// The opaque `decaf_448_precomputed_s` of libdecaf.
#[repr(C)]
struct PrecomputedTable {
    opaque: [u8; 0],
}

fn mask(is_set: bool) -> u64 {
    u64::from(is_set).wrapping_neg()
}

/// `gf_448_t` of libdecaf.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C, align(32))]
pub struct FieldElement([u64; 8]);

impl FieldElement {
    /// Returns the element with the given bytes as `gf_deserialize` leaves it, and whether
    /// the bytes are below `p`.
    pub fn deserialize(serial: &[u8; SER_BYTES]) -> (Self, bool) {
        let mut x = Self::default();
        let is_canonical = gf_448_deserialize(&mut x, serial, 0) != 0;
        (x, is_canonical)
    }

    pub fn serialize(&self) -> [u8; SER_BYTES] {
        let mut serial = [0; SER_BYTES];
        gf_448_serialize(&mut serial, self);
        serial
    }

    pub fn strong_reduce(&self) -> Self {
        let mut out = *self;
        gf_448_strong_reduce(&mut out);
        out
    }

    pub fn weak_reduce(&self) -> Self {
        let mut out = *self;
        shim_gf_weak_reduce(&mut out);
        out
    }

    pub fn add(&self, b: &Self) -> Self {
        let mut out = Self::default();
        gf_448_add(&mut out, self, b);
        out
    }

    pub fn sub(&self, b: &Self) -> Self {
        let mut out = Self::default();
        gf_448_sub(&mut out, self, b);
        out
    }

    pub fn add_nr(&self, b: &Self) -> Self {
        let mut out = Self::default();
        shim_gf_add_nr(&mut out, self, b);
        out
    }

    pub fn sub_nr(&self, b: &Self) -> Self {
        let mut out = Self::default();
        shim_gf_sub_nr(&mut out, self, b);
        out
    }

    pub fn subx_nr(&self, b: &Self, amt: u32) -> Self {
        let mut out = Self::default();
        shim_gf_subx_nr(&mut out, self, b, amt.cast_signed());
        out
    }

    pub fn mul(&self, b: &Self) -> Self {
        let mut out = Self::default();
        gf_448_mul(&mut out, self, b);
        out
    }

    pub fn sqr(&self) -> Self {
        let mut out = Self::default();
        gf_448_sqr(&mut out, self);
        out
    }

    /// Returns `self` squared `n` times, for `n` of at least one.
    pub fn sqrn(&self, n: u32) -> Self {
        let mut out = Self::default();
        shim_gf_sqrn(&mut out, self, n.cast_signed());
        out
    }

    /// Returns `self * w`, for `w` below `2^28`.
    pub fn mulw_unsigned(&self, w: u32) -> Self {
        let mut out = Self::default();
        gf_448_mulw_unsigned(&mut out, self, w);
        out
    }

    pub fn mulw(&self, w: i32) -> Self {
        let mut out = Self::default();
        shim_gf_mulw(&mut out, self, w);
        out
    }

    /// Returns the inverse square root of `self`, and whether `self` has one.
    pub fn isr(&self) -> (Self, bool) {
        let mut root = Self::default();
        let is_square = gf_448_isr(&mut root, self) != 0;
        (root, is_square)
    }

    /// Returns `1 / self` by the steps of the static `gf_invert` of `decaf.tmpl.c`.
    pub fn invert(&self) -> Self {
        let mut out = Self::default();
        shim_gf_invert(&mut out, self);
        out
    }

    pub fn eq(&self, b: &Self) -> bool {
        gf_448_eq(self, b) != 0
    }

    pub fn lobit(&self) -> bool {
        gf_448_lobit(self) != 0
    }

    pub fn mul_qnr(&self) -> Self {
        let mut out = Self::default();
        shim_gf_mul_qnr(&mut out, self);
        out
    }

    pub fn div_qnr(&self) -> Self {
        let mut out = Self::default();
        shim_gf_div_qnr(&mut out, self);
        out
    }

    pub fn cond_sel(y: &Self, z: &Self, is_z: bool) -> Self {
        let mut out = Self::default();
        shim_gf_cond_sel(&mut out, y, z, mask(is_z));
        out
    }

    pub fn cond_neg(&self, neg: bool) -> Self {
        let mut out = *self;
        shim_gf_cond_neg(&mut out, mask(neg));
        out
    }

    pub fn cond_swap(x: &mut Self, y: &mut Self, swap: bool) {
        shim_gf_cond_swap(x, y, mask(swap));
    }
}

/// `decaf_448_scalar_t` of libdecaf.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct Scalar([u64; 7]);

impl Scalar {
    /// Returns the scalar with the given limbs, reduced or not.
    pub fn from_limbs(limbs: [u64; 7]) -> Self {
        Self(limbs)
    }

    /// Returns the scalar with the given bytes, reduced, and whether they are below the
    /// group order.
    pub fn decode(ser: &[u8; SER_BYTES]) -> (Self, bool) {
        let mut out = Self::default();
        let is_canonical = decaf_448_scalar_decode(&mut out, ser) == SUCCESS;
        (out, is_canonical)
    }

    pub fn decode_long(ser: &[u8]) -> Self {
        let mut out = Self::default();
        // SAFETY: The pointer and the length are those of `ser`, and C only reads through it.
        unsafe { decaf_448_scalar_decode_long(&mut out, ser.as_ptr(), ser.len()) };
        out
    }

    pub fn encode(&self) -> [u8; SER_BYTES] {
        let mut ser = [0; SER_BYTES];
        decaf_448_scalar_encode(&mut ser, self);
        ser
    }

    pub fn add(&self, b: &Self) -> Self {
        let mut out = Self::default();
        decaf_448_scalar_add(&mut out, self, b);
        out
    }

    pub fn sub(&self, b: &Self) -> Self {
        let mut out = Self::default();
        decaf_448_scalar_sub(&mut out, self, b);
        out
    }

    pub fn mul(&self, b: &Self) -> Self {
        let mut out = Self::default();
        decaf_448_scalar_mul(&mut out, self, b);
        out
    }

    pub fn halve(&self) -> Self {
        let mut out = Self::default();
        decaf_448_scalar_halve(&mut out, self);
        out
    }

    /// Returns `1 / self`, and whether `self` is nonzero.
    pub fn invert(&self) -> (Self, bool) {
        let mut out = Self::default();
        let is_nonzero = decaf_448_scalar_invert(&mut out, self) == SUCCESS;
        (out, is_nonzero)
    }

    pub fn set_unsigned(w: u64) -> Self {
        let mut out = Self::default();
        decaf_448_scalar_set_unsigned(&mut out, w);
        out
    }

    pub fn eq(&self, b: &Self) -> bool {
        decaf_448_scalar_eq(self, b) != 0
    }

    pub fn cond_sel(a: &Self, b: &Self, pick_b: bool) -> Self {
        let mut out = Self::default();
        decaf_448_scalar_cond_sel(&mut out, a, b, mask(pick_b));
        out
    }
}

/// `decaf_448_point_t` of libdecaf.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct Point {
    x: FieldElement,
    y: FieldElement,
    z: FieldElement,
    t: FieldElement,
}

impl Point {
    pub fn base() -> Self {
        // SAFETY: The static is a constant of libdecaf that nothing writes.
        unsafe { decaf_448_point_base }
    }

    pub fn identity() -> Self {
        // SAFETY: The static is a constant of libdecaf that nothing writes.
        unsafe { decaf_448_point_identity }
    }

    /// Returns `s`, `inv_el_sum` and `inv_el_m1` of the encoding of `self`, serialized.
    pub fn deisogenize(&self, toggle_s: bool, toggle_altx: bool) -> [[u8; SER_BYTES]; 3] {
        let (mut s, mut inv_el_sum, mut inv_el_m1) = Default::default();
        decaf_448_deisogenize(
            &mut s,
            &mut inv_el_sum,
            &mut inv_el_m1,
            self,
            mask(toggle_s),
            mask(toggle_altx),
            0,
        );
        [s, inv_el_sum, inv_el_m1].map(|element: FieldElement| element.serialize())
    }

    pub fn point_encode(&self) -> [u8; SER_BYTES] {
        let mut ser = [0; SER_BYTES];
        decaf_448_point_encode(&mut ser, self);
        ser
    }

    /// Returns the point with the given encoding, and whether the encoding is valid.
    pub fn point_decode(ser: &[u8; SER_BYTES], allow_identity: bool) -> (Self, bool) {
        let mut pt = Self::default();
        let is_valid = decaf_448_point_decode(&mut pt, ser, mask(allow_identity)) == SUCCESS;
        (pt, is_valid)
    }

    pub fn point_eq(&self, q: &Self) -> bool {
        decaf_448_point_eq(self, q) != 0
    }

    pub fn point_valid(&self) -> bool {
        decaf_448_point_valid(self) != 0
    }

    pub fn point_add(&self, r: &Self) -> Self {
        let mut out = Self::default();
        decaf_448_point_add(&mut out, self, r);
        out
    }

    pub fn point_sub(&self, r: &Self) -> Self {
        let mut out = Self::default();
        decaf_448_point_sub(&mut out, self, r);
        out
    }

    pub fn point_double(&self) -> Self {
        let mut out = Self::default();
        decaf_448_point_double(&mut out, self);
        out
    }

    pub fn point_negate(&self) -> Self {
        let mut out = Self::default();
        decaf_448_point_negate(&mut out, self);
        out
    }

    pub fn point_scalarmul(&self, scalar: &Scalar) -> Self {
        let mut out = Self::default();
        decaf_448_point_scalarmul(&mut out, self, scalar);
        out
    }

    /// Returns the encoding of `scalar` times the point encoded in `base`, and whether
    /// `base` is valid.
    pub fn direct_scalarmul(
        base: &[u8; SER_BYTES],
        scalar: &Scalar,
        allow_identity: bool,
        short_circuit: bool,
    ) -> ([u8; SER_BYTES], bool) {
        let mut scaled = [0; SER_BYTES];
        let is_valid = decaf_448_direct_scalarmul(
            &mut scaled,
            base,
            scalar,
            mask(allow_identity),
            mask(short_circuit),
        ) == SUCCESS;
        (scaled, is_valid)
    }

    pub fn point_double_scalarmul(&self, scalarb: &Scalar, c: &Self, scalarc: &Scalar) -> Self {
        let mut out = Self::default();
        decaf_448_point_double_scalarmul(&mut out, self, scalarb, c, scalarc);
        out
    }

    pub fn point_dual_scalarmul(&self, scalar1: &Scalar, scalar2: &Scalar) -> (Self, Self) {
        let (mut a1, mut a2) = (Self::default(), Self::default());
        decaf_448_point_dual_scalarmul(&mut a1, &mut a2, self, scalar1, scalar2);
        (a1, a2)
    }

    /// Returns `scalar * self` by a comb table that `decaf_448_precompute` builds for `self`.
    pub fn precompute_and_scalarmul(&self, scalar: &Scalar) -> Self {
        let mut out = Self::default();
        shim_precomputed_scalarmul(&mut out, self, scalar);
        out
    }

    /// Returns `scalar` times the generator, from libdecaf's own comb table.
    pub fn base_precomputed_scalarmul(scalar: &Scalar) -> Self {
        let mut out = Self::default();
        // SAFETY: The static points to the constant table of the generator. C only reads it.
        unsafe { decaf_448_precomputed_scalarmul(&mut out, decaf_448_precomputed_base, scalar) };
        out
    }

    pub fn base_double_scalarmul_non_secret(
        scalar1: &Scalar,
        base2: &Self,
        scalar2: &Scalar,
    ) -> Self {
        let mut out = Self::default();
        decaf_448_base_double_scalarmul_non_secret(&mut out, scalar1, base2, scalar2);
        out
    }

    pub fn point_cond_sel(a: &Self, b: &Self, pick_b: bool) -> Self {
        let mut out = Self::default();
        decaf_448_point_cond_sel(&mut out, a, b, mask(pick_b));
        out
    }

    pub fn point_debugging_torque(&self) -> Self {
        let mut out = Self::default();
        decaf_448_point_debugging_torque(&mut out, self);
        out
    }

    pub fn point_debugging_pscale(&self, factor: &[u8; SER_BYTES]) -> Self {
        let mut out = Self::default();
        decaf_448_point_debugging_pscale(&mut out, self, factor);
        out
    }

    pub fn point_mul_by_ratio_and_encode_like_eddsa(&self) -> [u8; EDDSA_BYTES] {
        let mut enc = [0; EDDSA_BYTES];
        decaf_448_point_mul_by_ratio_and_encode_like_eddsa(&mut enc, self);
        enc
    }

    /// Returns the point with the given Ed448 encoding, and whether the encoding is valid.
    pub fn point_decode_like_eddsa_and_mul_by_ratio(enc: &[u8; EDDSA_BYTES]) -> (Self, bool) {
        let mut p = Self::default();
        let is_valid = decaf_448_point_decode_like_eddsa_and_mul_by_ratio(&mut p, enc) == SUCCESS;
        (p, is_valid)
    }

    pub fn point_mul_by_ratio_and_encode_like_x448(&self) -> [u8; SER_BYTES] {
        let mut out = [0; SER_BYTES];
        decaf_448_point_mul_by_ratio_and_encode_like_x448(&mut out, self);
        out
    }

    pub fn point_from_hash_nonuniform(ser: &[u8; SER_BYTES]) -> Self {
        let mut pt = Self::default();
        decaf_448_point_from_hash_nonuniform(&mut pt, ser);
        pt
    }

    pub fn point_from_hash_uniform(hashed_data: &[u8; 2 * SER_BYTES]) -> Self {
        let mut pt = Self::default();
        decaf_448_point_from_hash_uniform(&mut pt, hashed_data);
        pt
    }

    /// Returns bytes that map to `self` for the hint `which`, and whether there are any.
    pub fn invert_elligator_nonuniform(&self, which: u32) -> ([u8; SER_BYTES], bool) {
        let mut recovered = [0; SER_BYTES];
        let is_found =
            decaf_448_invert_elligator_nonuniform(&mut recovered, self, which) == SUCCESS;
        (recovered, is_found)
    }

    /// Returns the first half of 112 bytes that map to `self`, given the second half, and
    /// whether there is one for the hint `which`.
    pub fn invert_elligator_uniform(
        &self,
        second_half: &[u8; SER_BYTES],
        which: u32,
    ) -> ([u8; SER_BYTES], bool) {
        let mut partial = [0; 2 * SER_BYTES];
        partial[SER_BYTES..].copy_from_slice(second_half);
        let is_found = decaf_448_invert_elligator_uniform(&mut partial, self, which) == SUCCESS;
        let mut recovered = [0; SER_BYTES];
        recovered.copy_from_slice(&partial[..SER_BYTES]);
        (recovered, is_found)
    }
}

/// `decaf_eddsa_448_keypair_t` of libdecaf.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Keypair {
    privkey: [u8; EDDSA_BYTES],
    pubkey: [u8; EDDSA_BYTES],
}

impl Keypair {
    pub fn decaf_ed448_derive_keypair(privkey: &[u8; EDDSA_BYTES]) -> Self {
        let mut keypair = Self {
            privkey: [0; EDDSA_BYTES],
            pubkey: [0; EDDSA_BYTES],
        };
        decaf_ed448_derive_keypair(&mut keypair, privkey);
        keypair
    }

    pub fn decaf_ed448_keypair_extract_public_key(&self) -> [u8; EDDSA_BYTES] {
        let mut pubkey = [0; EDDSA_BYTES];
        decaf_ed448_keypair_extract_public_key(&mut pubkey, self);
        pubkey
    }

    pub fn decaf_ed448_keypair_extract_private_key(&self) -> [u8; EDDSA_BYTES] {
        let mut privkey = [0; EDDSA_BYTES];
        decaf_ed448_keypair_extract_private_key(&mut privkey, self);
        privkey
    }

    /// Returns the signature of `message`, in the prehash mode of the domain separation if
    /// `is_prehashed` is set. Panics if the context is longer than 255 bytes.
    pub fn decaf_ed448_keypair_sign(
        &self,
        message: &[u8],
        is_prehashed: bool,
        context: &[u8],
    ) -> [u8; 2 * EDDSA_BYTES] {
        let mut signature = [0; 2 * EDDSA_BYTES];
        // SAFETY: Each pointer comes with the length of its slice, and C only reads through it.
        unsafe {
            decaf_ed448_keypair_sign(
                &mut signature,
                self,
                message.as_ptr(),
                message.len(),
                u8::from(is_prehashed),
                context.as_ptr(),
                context_len(context),
            );
        }
        signature
    }

    /// Returns the Ed448ph signature of `message`, hashed by libdecaf.
    pub fn decaf_ed448_keypair_sign_prehash(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> [u8; 2 * EDDSA_BYTES] {
        let mut signature = [0; 2 * EDDSA_BYTES];
        // SAFETY: Each pointer comes with the length of its slice, and C only reads through it.
        unsafe {
            shim_ed448_keypair_sign_prehash(
                &mut signature,
                self,
                message.as_ptr(),
                message.len(),
                context.as_ptr(),
                context_len(context),
            );
        }
        signature
    }
}

fn context_len(context: &[u8]) -> u8 {
    u8::try_from(context.len()).expect("libdecaf takes a context of at most 255 bytes")
}

/// Returns the u-coordinate of `scalar` times the point with u-coordinate `base`, and whether
/// it is nonzero.
pub fn x448(base: &[u8; SER_BYTES], scalar: &[u8; SER_BYTES]) -> ([u8; SER_BYTES], bool) {
    let mut shared = [0; SER_BYTES];
    let is_nonzero = decaf_x448(&mut shared, base, scalar) == SUCCESS;
    (shared, is_nonzero)
}

pub fn x448_generate_key(scalar: &[u8; SER_BYTES]) -> [u8; SER_BYTES] {
    let mut out = [0; SER_BYTES];
    decaf_x448_generate_key(&mut out, scalar);
    out
}

pub fn x448_derive_public_key(scalar: &[u8; SER_BYTES]) -> [u8; SER_BYTES] {
    let mut out = [0; SER_BYTES];
    decaf_x448_derive_public_key(&mut out, scalar);
    out
}

pub fn ed448_derive_public_key(privkey: &[u8; EDDSA_BYTES]) -> [u8; EDDSA_BYTES] {
    let mut pubkey = [0; EDDSA_BYTES];
    decaf_ed448_derive_public_key(&mut pubkey, privkey);
    pubkey
}

/// Returns the signature of `message` under `privkey`. libdecaf aborts if `pubkey` is not the
/// public key of `privkey`.
pub fn ed448_sign(
    privkey: &[u8; EDDSA_BYTES],
    pubkey: &[u8; EDDSA_BYTES],
    message: &[u8],
    is_prehashed: bool,
    context: &[u8],
) -> [u8; 2 * EDDSA_BYTES] {
    let mut signature = [0; 2 * EDDSA_BYTES];
    // SAFETY: Each pointer comes with the length of its slice, and C only reads through it.
    unsafe {
        decaf_ed448_sign(
            &mut signature,
            privkey,
            pubkey,
            message.as_ptr(),
            message.len(),
            u8::from(is_prehashed),
            context.as_ptr(),
            context_len(context),
        );
    }
    signature
}

/// Returns whether `signature` verifies on `message`.
pub fn ed448_verify(
    signature: &[u8; 2 * EDDSA_BYTES],
    pubkey: &[u8; EDDSA_BYTES],
    message: &[u8],
    is_prehashed: bool,
    context: &[u8],
) -> bool {
    // SAFETY: Each pointer comes with the length of its slice, and C only reads through it.
    let ret = unsafe {
        decaf_ed448_verify(
            signature,
            pubkey,
            message.as_ptr(),
            message.len(),
            u8::from(is_prehashed),
            context.as_ptr(),
            context_len(context),
        )
    };
    ret == SUCCESS
}

/// Returns whether `signature` verifies as Ed448ph on `message`, hashed by libdecaf.
pub fn ed448_verify_prehash(
    signature: &[u8; 2 * EDDSA_BYTES],
    pubkey: &[u8; EDDSA_BYTES],
    message: &[u8],
    context: &[u8],
) -> bool {
    // SAFETY: Each pointer comes with the length of its slice, and C only reads through it.
    let ret = unsafe {
        shim_ed448_verify_prehash(
            signature,
            pubkey,
            message.as_ptr(),
            message.len(),
            context.as_ptr(),
            context_len(context),
        )
    };
    ret == SUCCESS
}

pub fn ed448_convert_public_key_to_x448(ed: &[u8; EDDSA_BYTES]) -> [u8; SER_BYTES] {
    let mut x = [0; SER_BYTES];
    decaf_ed448_convert_public_key_to_x448(&mut x, ed);
    x
}

pub fn ed448_convert_private_key_to_x448(ed: &[u8; EDDSA_BYTES]) -> [u8; SER_BYTES] {
    let mut x = [0; SER_BYTES];
    decaf_ed448_convert_private_key_to_x448(&mut x, ed);
    x
}
