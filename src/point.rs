//! Points of the twisted Edwards curve `-x^2 + y^2 = 1 + d * x^2 * y^2` with `d = -39082`,
//! which is 2-isogenous to Ed448-Goldilocks, and the Decaf448 group on it.
//!
//! The functions follow `per_curve/decaf.tmpl.c` of libdecaf, instantiated for
//! `ed448goldilocks`, and keep their names.

#![allow(
    clippy::must_use_candidate,
    clippy::return_self_not_must_use,
    reason = "the functions keep the shape of libdecaf"
)]
#![cfg_attr(
    not(feature = "hazmat"),
    allow(unreachable_pub, reason = "the hazmat feature exports the items")
)]
#![cfg_attr(
    not(any(feature = "hazmat", test)),
    allow(dead_code, reason = "the public types do not use every function")
)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::cast_sign_loss,
    clippy::unnecessary_cast,
    trivial_numeric_casts,
    reason = "the window arithmetic keeps a few low bits of a word, and the width of a word depends on the target"
)]

mod tables;

use core::{array, fmt, hint};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use crate::field::avx2::{Avx2, FieldElementX4, LadderScratch};
use crate::{
    field::{FieldElement, InverseSquareRoot, SER_BYTES},
    scalar::{RecodedScalar, SCALAR_BITS, SCALAR_LIMBS, Scalar, Word, lattice},
};

/// The bits of a scalar limb.
const WBITS: usize = Word::BITS as usize;

/// The window of the variable-base multiplications, `window_bits` of libdecaf.
const DECAF_WINDOW_BITS: usize = 5;

/// The combs of the fixed-base table, `combs` of libdecaf's `curve_data.py`.
const COMBS_N: usize = 5;

/// The teeth of a comb.
const COMBS_T: usize = 5;

/// The spacing of the teeth.
const COMBS_S: usize = 18;

/// The table bits of the generator in the variable-time double multiplication, `wnaf` of
/// libdecaf's `curve_data.py`.
const DECAF_WNAF_FIXED_TABLE_BITS: usize = 5;

/// The table bits of the other point in the variable-time double multiplication.
const DECAF_WNAF_VAR_TABLE_BITS: usize = 3;

/// The bit the scalar of the generator is split at in the verification with half-size
/// scalars, as in crrl's `verify_helper_vartime`.
const WNAF_SPLIT_BITS: i32 = 225;

/// The cofactor of the curve, RFC 7748, section 4.2.
const COFACTOR: u8 = 4;

/// The factor between a point and its X448 encoding, `x_encode_ratio` of libdecaf.
const DECAF_X448_ENCODE_RATIO: u32 = 2;

/// The bytes of an X448 public key.
pub(crate) const X_PUBLIC_BYTES: usize = SER_BYTES;

/// The bytes of an X448 private key.
pub(crate) const X_PRIVATE_BYTES: usize = X_PUBLIC_BYTES;

/// The bits of an X448 private key, RFC 7748, section 5.
const X_PRIVATE_BITS: usize = 448;

/// The bytes of an Ed448 public key, RFC 8032, section 5.2.5.
pub(crate) const DECAF_EDDSA_448_PUBLIC_BYTES: usize = 57;

/// The bytes of an Ed448 private key.
pub(crate) const DECAF_EDDSA_448_PRIVATE_BYTES: usize = DECAF_EDDSA_448_PUBLIC_BYTES;

/// The u-coordinate of a point of Curve448 as X448 encodes it: a public key or a shared
/// secret.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct XCoordinate(pub [u8; X_PUBLIC_BYTES]);

impl ConditionallySelectable for XCoordinate {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(array::from_fn(|i| {
            u8::conditional_select(&a.0[i], &b.0[i], choice)
        }))
    }
}

/// An X448 private key.
#[allow(missing_copy_implementations, reason = "it holds a private key")]
#[derive(Clone)]
pub struct XPrivateKey(pub(crate) [u8; X_PRIVATE_BYTES]);

impl XPrivateKey {
    /// Returns a reference to the bytes of the private key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; X_PRIVATE_BYTES] {
        &self.0
    }
}

impl From<[u8; X_PRIVATE_BYTES]> for XPrivateKey {
    fn from(bytes: [u8; X_PRIVATE_BYTES]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for XPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XPrivateKey").finish_non_exhaustive()
    }
}

/// The encoding of a point of Ed448 that RFC 8032 defines: a public key, or the first half
/// of a signature.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct EddsaPoint(pub [u8; DECAF_EDDSA_448_PUBLIC_BYTES]);

/// The u-coordinate of the X448 base point, `u = 5` of RFC 7748, section 4.2.
pub const DECAF_X448_BASE_POINT: XCoordinate = {
    let mut base = [0; X_PUBLIC_BYTES];
    base[0] = 5;
    XCoordinate(base)
};

/// `d` of Ed448-Goldilocks, RFC 8032, section 5.2.
const EDWARDS_D: i32 = -39081;

/// `d` of the isogenous twisted curve with `a = -1`, as in `decaf.tmpl.c` of libdecaf.
const TWISTED_D: i32 = EDWARDS_D - 1;

/// The absolute value of [`TWISTED_D`], which is negative.
const EFF_D: i32 = -TWISTED_D;

/// `2^450 - 1` modulo the group order, by the formula in `decaf.tmpl.c` of libdecaf.
const POINT_SCALARMUL_ADJUSTMENT: Scalar = Scalar::literal([
    0xc873_d6d5_4a7b_b0cf,
    0xe933_d8d7_23a7_0aad,
    0xbb12_4b65_129c_96fd,
    0x0000_0008_335d_c163,
    0,
    0,
    0,
]);

/// `2^(COMBS_N * COMBS_T * COMBS_S) - 1` modulo the group order.
const PRECOMPUTED_SCALARMUL_ADJUSTMENT: Scalar = POINT_SCALARMUL_ADJUSTMENT;

/// The square root of `-EDWARDS_D` below `p / 2`, by the formula in `decaf.tmpl.c` of libdecaf.
const RISTRETTO_FACTOR: FieldElement = FieldElement::literal([
    0x0042_ef0f_4557_2736,
    0x007b_f6aa_20ce_5296,
    0x00f4_fd6e_ded2_6033,
    0x0096_8c14_ba83_9a66,
    0x00b8_d54b_64a2_d780,
    0x006a_a0a1_f1a7_b8a5,
    0x0068_3bf6_8d72_2fa2,
    0x0022_d962_fbeb_24f7,
]);

/// Clears values that held secrets, where libdecaf calls `decaf_bzero`.
///
/// It does so under the `zeroize` feature only. A value that was moved or returned leaves
/// copies that this cannot reach.
macro_rules! decaf_bzero {
    ($($value:expr),+ $(,)?) => {
        $(
            #[cfg(feature = "zeroize")]
            zeroize::Zeroize::zeroize(&mut $value);
            #[cfg(not(feature = "zeroize"))]
            let _ = &mut $value;
        )+
    };
}
pub(crate) use decaf_bzero;

/// A point in extended coordinates, with `x * y = z * t`.
#[derive(Clone, Copy, Debug)]
pub struct Point {
    pub(crate) x: FieldElement,
    pub(crate) y: FieldElement,
    pub(crate) z: FieldElement,
    pub(crate) t: FieldElement,
}

/// A point with `z = 1`, as `((y - x) / 2, (y + x) / 2, d * x * y)`: an entry of a
/// precomputed table.
#[derive(Clone, Copy, Debug)]
struct Niels {
    pub(crate) a: FieldElement,
    pub(crate) b: FieldElement,
    pub(crate) c: FieldElement,
}

/// A point as `(y - x, y + x, 2 * d * t)` and `2 * z`.
///
/// Its first three coordinates are not a [`Niels`] point, which is why this type does not
/// hold one: they are scaled by `2 * z`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PNiels {
    a: FieldElement,
    b: FieldElement,
    c: FieldElement,
    z: FieldElement,
}

/// Whether an operation computes the coordinate `t` of its result, which a doubling does not
/// read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExtendedT {
    Compute,
    Skip,
}

impl ExtendedT {
    /// Returns [`Self::Skip`] if a doubling follows.
    fn skip_if(is_before_double: bool) -> Self {
        if is_before_double {
            Self::Skip
        } else {
            Self::Compute
        }
    }
}

/// Whether a decoder accepts the encoding of the identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Identity {
    /// The identity decodes.
    Allow,
    /// The identity is an invalid encoding.
    Reject,
}

impl Niels {
    /// Negates `self` in place if `neg` is set.
    fn cond_neg_niels(&mut self, neg: Choice) {
        FieldElement::cond_swap(&mut self.a, &mut self.b, neg);
        self.c = self.c.cond_neg(neg);
    }
}

impl PNiels {
    /// Negates `self` in place if `neg` is set.
    fn cond_neg_niels(&mut self, neg: Choice) {
        FieldElement::cond_swap(&mut self.a, &mut self.b, neg);
        self.c = self.c.cond_neg(neg);
    }
}

/// The comb tables of a point.
#[derive(Clone, Copy, Debug)]
pub struct Precomputed {
    table: [Niels; COMBS_N << (COMBS_T - 1)],
}

impl Precomputed {
    /// The comb tables of the generator.
    pub const BASE: Self = Self {
        table: tables::PRECOMPUTED_BASE,
    };
}

impl Default for Point {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl ConditionallySelectable for Point {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            x: FieldElement::cond_sel(&a.x, &b.x, choice),
            y: FieldElement::cond_sel(&a.y, &b.y, choice),
            z: FieldElement::cond_sel(&a.z, &b.z, choice),
            t: FieldElement::cond_sel(&a.t, &b.t, choice),
        }
    }
}

/// A step of a variable-time multiplication: add `addend` times the point at bit `power`.
#[derive(Clone, Copy, Debug)]
struct SmvtControl {
    power: i32,
    addend: i32,
}

/// Returns the signed digits of `scalar` from the top down and their count, with an end
/// marker after them. `N` is `SCALAR_BITS / (table_bits + 1) + 3`.
///
/// The time depends on `scalar`.
fn recode_wnaf<const TABLE_BITS: usize, const N: usize>(
    scalar: &Scalar,
) -> ([SmvtControl; N], usize) {
    const { assert!(N == SCALAR_BITS / (TABLE_BITS + 1) + 3) };
    let table_bits = TABLE_BITS;
    let table_size = N;
    let mut control = [SmvtControl {
        power: -1,
        addend: 0,
    }; N];
    // at the end
    let mut position = table_size - 1;

    // place the end marker
    control[position] = SmvtControl {
        power: -1,
        addend: 0,
    };

    // PERF: Could negate scalar if it's large. But then would need more cases
    // in the actual code that uses it, all for an expected reduction of like 1/5 op.
    // Probably not worth it.

    let limbs = scalar.limbs();
    let mut current: u64 = (limbs[0] & 0xFFFF) as u64;
    let mask: u32 = (1 << (table_bits + 1)) - 1;

    const B_OVER_16: usize = size_of::<Word>() / 2;
    for w in 1..(SCALAR_BITS - 1) / 16 + 3 {
        if w < (SCALAR_BITS - 1) / 16 + 1 {
            // Refill the 16 high bits of current
            current += u64::from(((limbs[w / B_OVER_16] >> (16 * (w % B_OVER_16))) << 16) as u32);
        }

        while current & 0xFFFF != 0 {
            debug_assert!(position > 0);
            let pos = (current as u32).trailing_zeros();
            let odd = (current as u32) >> pos;
            let mut delta = (odd & mask) as i32;
            if odd & (1 << (table_bits + 1)) != 0 {
                delta -= 1 << (table_bits + 1);
            }
            if delta >= 0 {
                current -= (delta as u64) << pos;
            } else {
                current += ((-delta) as u64) << pos;
            }
            position -= 1;
            control[position] = SmvtControl {
                power: (pos as usize + 16 * (w - 1)) as i32,
                addend: delta,
            };
        }
        current >>= 16;
    }
    debug_assert!(current == 0);

    let n = table_size - position;
    control.copy_within(position.., 0);
    (control, n - 1)
}

/// Writes `elem` to the entry of `table` at `idx`, writing every entry.
fn constant_time_insert<T: ConditionallySelectable>(table: &mut [T], elem: &T, idx: Word) {
    for (j, entry) in table.iter_mut().enumerate() {
        entry.conditional_assign(elem, (j as Word).ct_eq(&idx));
    }
}

/// Returns the window of `scalar` at bit `i`, recoded, and whether it is to be negated.
fn fixed_window(scalar: &RecodedScalar, i: usize) -> (Word, Choice) {
    const WINDOW: usize = DECAF_WINDOW_BITS;
    const WINDOW_MASK: Word = (1 << WINDOW) - 1;
    const WINDOW_T_MASK: Word = WINDOW_MASK >> 1;

    let limbs = scalar.limbs();
    let mut bits = limbs[i / WBITS] >> (i % WBITS);
    if i % WBITS >= WBITS - WINDOW && i / WBITS < SCALAR_LIMBS - 1 {
        bits ^= limbs[i / WBITS + 1] << (WBITS - (i % WBITS));
    }
    bits &= WINDOW_MASK;
    let inv = (bits >> (WINDOW - 1)).wrapping_sub(1);
    bits ^= inv;
    (bits & WINDOW_T_MASK, Choice::from((inv & 1) as u8))
}

/// Writes the inverses of the nonzero `input` to `out`, for two elements or more.
fn gf_batch_invert(out: &mut [FieldElement], input: &[FieldElement]) {
    let n = input.len();
    debug_assert!(n > 1 && out.len() == n);

    out[1] = input[0];
    for i in 1..n - 1 {
        out[i + 1] = out[i].mul(&input[i]);
    }
    out[0] = out[n - 1].mul(&input[n - 1]);

    out[0] = out[0].invert();

    for i in (1..n).rev() {
        out[i] = out[i].mul(&out[0]);
        out[0] = out[0].mul(&input[i]);
    }
}

/// Returns the points of `table` with `z = 1`.
fn batch_normalize_niels<const N: usize>(table: &[PNiels; N]) -> [Niels; N] {
    let mut zs = table.map(|pn| pn.z);
    let mut zis = [FieldElement::ZERO; N];
    gf_batch_invert(&mut zis, &zs);

    let out = array::from_fn(|i| Niels {
        a: table[i].a.mul(&zis[i]).strong_reduce(),
        b: table[i].b.mul(&zis[i]).strong_reduce(),
        c: table[i].c.mul(&zis[i]).strong_reduce(),
    });

    decaf_bzero!(zs, zis);
    out
}

/// A table entry that [`constant_time_lookup`] can select.
trait Lookup: Copy {
    /// The entry with every word zero.
    const ZERO: Self;

    /// Sets in `self` the bits of `entry` that `mask` selects.
    fn or_masked(&mut self, entry: &Self, mask: Word);
}

impl Lookup for Niels {
    const ZERO: Self = Self {
        a: FieldElement::ZERO,
        b: FieldElement::ZERO,
        c: FieldElement::ZERO,
    };

    fn or_masked(&mut self, entry: &Self, mask: Word) {
        self.a.or_masked(&entry.a, mask);
        self.b.or_masked(&entry.b, mask);
        self.c.or_masked(&entry.c, mask);
    }
}

impl Lookup for Point {
    const ZERO: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ZERO,
        z: FieldElement::ZERO,
        t: FieldElement::ZERO,
    };

    fn or_masked(&mut self, entry: &Self, mask: Word) {
        self.x.or_masked(&entry.x, mask);
        self.y.or_masked(&entry.y, mask);
        self.z.or_masked(&entry.z, mask);
        self.t.or_masked(&entry.t, mask);
    }
}

impl Lookup for PNiels {
    const ZERO: Self = Self {
        a: FieldElement::ZERO,
        b: FieldElement::ZERO,
        c: FieldElement::ZERO,
        z: FieldElement::ZERO,
    };

    fn or_masked(&mut self, entry: &Self, mask: Word) {
        self.a.or_masked(&entry.a, mask);
        self.b.or_masked(&entry.b, mask);
        self.c.or_masked(&entry.c, mask);
        self.z.or_masked(&entry.z, mask);
    }
}

/// Returns the word of all ones if `x` is zero, and zero otherwise.
fn word_is_zero(x: Word) -> Word {
    let is_nonzero = (x | x.wrapping_neg()) >> (WBITS - 1);
    // Without the barrier the compiler may turn the mask into a branch on `x`.
    hint::black_box(is_nonzero).wrapping_sub(1)
}

/// Returns the entry of `table` at `idx`, or the zero entry if there is none.
///
/// As `constant_time_lookup` of libdecaf, it reads every entry and keeps the one whose
/// index matches through a mask.
fn constant_time_lookup<T: Lookup>(table: &[T], idx: Word) -> T {
    let mut out = T::ZERO;
    for (j, entry) in (0..).zip(table) {
        out.or_masked(entry, word_is_zero(idx ^ j));
    }
    out
}

impl Point {
    /// The identity, `(0, 1)`.
    pub const IDENTITY: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ONE,
        z: FieldElement::ONE,
        t: FieldElement::ZERO,
    };

    /// The generator of the prime-order subgroup, `point_base` of libdecaf's `decaf_tables.c`.
    pub const BASE: Self = Self {
        x: FieldElement::literal([
            0x0000_0000_0000_0000,
            0x0000_0000_0000_0000,
            0x0000_0000_0000_0000,
            0x0080_0000_0000_0000,
            0x00ff_ffff_ffff_fffe,
            0x00ff_ffff_ffff_ffff,
            0x00ff_ffff_ffff_ffff,
            0x007f_ffff_ffff_ffff,
        ]),
        y: FieldElement::literal([
            0x0060_79b4_dfdd_4a64,
            0x000c_1e3a_b470_a1c8,
            0x0044_d73f_48e5_199b,
            0x0050_4527_1414_1818,
            0x004c_74c3_93d5_242c,
            0x0024_0805_2643_7050,
            0x00d4_8d06_c130_78ca,
            0x0085_08de_14f0_4286,
        ]),
        z: FieldElement::ONE,
        t: FieldElement::literal([
            0x00e3_c816_dc19_8105,
            0x0062_0718_33f4_e093,
            0x004d_de98_e342_1403,
            0x00a3_19b5_7519_c985,
            0x0079_4be9_5638_2384,
            0x00e1_ddc2_b86d_a60f,
            0x0050_e23d_5682_a9ff,
            0x006d_3669_e173_c6a4,
        ]),
    };

    /// Returns `s`, `inv_el_sum` and `inv_el_m1` of the encoding of `self`.
    pub fn deisogenize(
        &self,
        toggle_s: Choice,
        toggle_altx: Choice,
    ) -> (FieldElement, FieldElement, FieldElement) {
        let p = self;
        let t1 = p.x.add(&p.t);
        let t2 = p.x.sub(&p.t);
        // t3 = num
        let t3 = t1.mul(&t2);
        let t2 = p.x.sqr();
        let t1 = t2.mul(&t3);
        // -x^2 * (a-d) * num
        let t2 = t1.mulw::<{ -1 - TWISTED_D }>();
        // t1 = isr
        let t1 = t2.isr().root;
        // t2 = ratio
        let t2 = t1.mul(&t3);
        let t4 = t2.mul(&RISTRETTO_FACTOR);
        let negx = t4.lobit() ^ toggle_altx;
        let t2 = t2.cond_neg(negx);
        let t3 = t2.mul(&p.z);
        let t3 = t3.sub(&p.t);
        let t2 = t3.mul(&p.x);
        let t4 = t2.mulw::<{ -1 - TWISTED_D }>();
        let s = t4.mul(&t1);
        let lobs = s.lobit();
        let s = s.cond_neg(lobs);
        let inv_el_m1 = p.x.cond_neg(!lobs ^ negx ^ toggle_s);
        let inv_el_m1 = inv_el_m1.add(&p.t);
        (s, t3, inv_el_m1)
    }

    /// Returns the Decaf448 encoding of `self`.
    pub fn point_encode(&self) -> [u8; SER_BYTES] {
        let zero = Choice::from(0);
        let (s, _, _) = self.deisogenize(zero, zero);
        s.serialize()
    }

    /// Returns the point with the given Decaf448 encoding, and whether the encoding is valid.
    pub fn point_decode(ser: &[u8; SER_BYTES], identity: Identity) -> CtOption<Self> {
        let allow_identity = Choice::from(u8::from(identity == Identity::Allow));
        let s = FieldElement::deserialize(ser);
        let mut succ = s.is_some();
        let s = s.unwrap_or(FieldElement::ZERO);
        succ &= allow_identity | !s.eq(&FieldElement::ZERO);
        succ &= !s.lobit();

        // s^2 = -as^2
        let s2 = s.sqr();
        // 1+as^2
        let den = FieldElement::ONE.sub(&s2);
        // 1-as^2
        let ynum = FieldElement::ONE.add(&s2);
        let num = s2.mulw::<{ -4 * TWISTED_D }>();
        // tmp = den^2
        let tmp = den.sqr();
        // num = den^2 - 4*d*s^2
        let num = tmp.add(&num);
        // tmp2 = num*den^2
        let tmp2 = num.mul(&tmp);
        // isr = 1/sqrt(num*den^2)
        let InverseSquareRoot {
            root: isr,
            is_square,
        } = tmp2.isr();
        succ &= is_square;
        // isr*den
        let tmp = isr.mul(&den);
        // isr*den*(1-as^2)
        let y = tmp.mul(&ynum);
        // s*isr*den
        let tmp2 = tmp.mul(&s);
        // 2*s*isr*den
        let tmp2 = tmp2.add(&tmp2);
        // 2*s*isr^2*den
        let tmp = tmp2.mul(&isr);
        // 2*s*isr^2*den*num
        let x = tmp.mul(&num);
        // 2*s*isr*den*magic
        let tmp = tmp2.mul(&RISTRETTO_FACTOR);
        // flip x
        let x = x.cond_neg(tmp.lobit());

        // Fill in z and t
        let p = Self {
            x,
            y,
            z: FieldElement::ONE,
            t: x.mul(&y),
        };

        debug_assert!(bool::from(p.point_valid() | !succ));
        CtOption::new(p, succ)
    }

    /// Returns `self - r`.
    pub fn point_sub(&self, r: &Self) -> Self {
        let q = self;
        let b = q.y.sub_nr(&q.x); // 3+e
        let d = r.y.sub_nr(&r.x); // 3+e
        let c = r.y.add_nr(&r.x); // 2+e
        let a = c.mul(&b);
        let b = q.y.add_nr(&q.x); // 2+e
        let y = d.mul(&b);
        let b = r.t.mul(&q.t);
        let x = b.mulw::<{ 2 * EFF_D }>();
        let b = a.add_nr(&y); // 2+e
        let c = y.sub_nr(&a); // 3+e
        let a = q.z.mul(&r.z);
        let mut a = a.add_nr(&a); // 2+e
        if FieldElement::HEADROOM <= 3 {
            a = a.weak_reduce(); // or 1+e
        }
        // TWISTED_D is negative.
        let y = a.sub_nr(&x); // 4+e or 3+e
        let a = a.add_nr(&x); // 3+e or 2+e
        Self {
            z: a.mul(&y),
            x: y.mul(&c),
            y: a.mul(&b),
            t: b.mul(&c),
        }
    }

    /// Returns `self + r`.
    pub fn point_add(&self, r: &Self) -> Self {
        let q = self;
        let b = q.y.sub_nr(&q.x); // 3+e
        let c = r.y.sub_nr(&r.x); // 3+e
        let d = r.y.add_nr(&r.x); // 2+e
        let a = c.mul(&b);
        let b = q.y.add_nr(&q.x); // 2+e
        let y = d.mul(&b);
        let b = r.t.mul(&q.t);
        let x = b.mulw::<{ 2 * EFF_D }>();
        let b = a.add_nr(&y); // 2+e
        let c = y.sub_nr(&a); // 3+e
        let a = q.z.mul(&r.z);
        let mut a = a.add_nr(&a); // 2+e
        if FieldElement::HEADROOM <= 3 {
            a = a.weak_reduce(); // or 1+e
        }
        // TWISTED_D is negative.
        let y = a.add_nr(&x); // 3+e or 2+e
        let a = a.sub_nr(&x); // 4+e or 3+e
        Self {
            z: a.mul(&y),
            x: y.mul(&c),
            y: a.mul(&b),
            t: b.mul(&c),
        }
    }

    /// Doubles `self` in place, as libdecaf does with the same point as source and target.
    fn double_in_place(&mut self, t_out: ExtendedT) {
        let q = &*self;
        let c = q.x.sqr();
        let a = q.y.sqr();
        let d = c.add_nr(&a); // 2+e
        let t = q.y.add_nr(&q.x); // 2+e
        let b = t.sqr();
        let b = b.subx_nr(&d, 3); // 4+e
        let t = a.sub_nr(&c); // 3+e
        let x = q.z.sqr();
        let z = x.add_nr(&x); // 2+e
        let mut a = z.subx_nr(&t, 4); // 6+e
        if FieldElement::HEADROOM == 5 {
            a = a.weak_reduce(); // or 1+e
        }
        self.x = a.mul(&b);
        self.z = t.mul(&a);
        self.y = t.mul(&d);
        self.t = match t_out {
            ExtendedT::Compute => b.mul(&d),
            ExtendedT::Skip => t,
        };
    }

    /// Returns `2 * self`.
    fn point_double_internal(&self, t_out: ExtendedT) -> Self {
        let mut p = *self;
        p.double_in_place(t_out);
        p
    }

    /// Returns `2 * self`.
    pub fn point_double(&self) -> Self {
        self.point_double_internal(ExtendedT::Compute)
    }

    /// Returns `-self`.
    pub fn point_negate(&self) -> Self {
        Self {
            x: FieldElement::ZERO.sub(&self.x),
            y: self.y,
            z: self.z,
            t: FieldElement::ZERO.sub(&self.t),
        }
    }

    fn pt_to_pniels(&self) -> PNiels {
        let a = self;
        PNiels {
            a: a.y.sub(&a.x),
            b: a.x.add(&a.y),
            c: a.t.mulw::<{ 2 * TWISTED_D }>(),
            z: a.z.add(&a.z),
        }
    }

    fn pniels_to_pt(d: &PNiels) -> Self {
        let eu = d.b.add(&d.a);
        let y = d.b.sub(&d.a);
        Self {
            t: y.mul(&eu),
            x: d.z.mul(&y),
            y: d.z.mul(&eu),
            z: d.z.sqr(),
        }
    }

    fn niels_to_pt(n: &Niels) -> Self {
        let y = n.b.add(&n.a);
        let x = n.b.sub(&n.a);
        Self {
            y,
            x,
            t: y.mul(&x),
            z: FieldElement::ONE,
        }
    }

    fn add_niels_to_pt(&mut self, e: &Niels, t: ExtendedT) {
        self.add_scaled_niels(&e.a, &e.b, &e.c, t);
    }

    /// Adds the point `(a, b, c)`, whose scaling `self.z` already carries.
    #[inline(always)]
    fn add_scaled_niels(
        &mut self,
        ea: &FieldElement,
        eb: &FieldElement,
        ec: &FieldElement,
        t: ExtendedT,
    ) {
        let d = self;
        let b = d.y.sub_nr(&d.x); // 3+e
        let a = ea.mul(&b);
        let b = d.x.add_nr(&d.y); // 2+e
        let y = eb.mul(&b);
        let x = ec.mul(&d.t);
        let c = a.add_nr(&y); // 2+e
        let b = y.sub_nr(&a); // 3+e
        let y = d.z.sub_nr(&x); // 3+e
        let a = x.add_nr(&d.z); // 2+e
        d.z = a.mul(&y);
        d.x = y.mul(&b);
        d.y = a.mul(&c);
        if t == ExtendedT::Compute {
            d.t = b.mul(&c);
        }
    }

    fn sub_niels_from_pt(&mut self, e: &Niels, t: ExtendedT) {
        self.sub_scaled_niels(&e.a, &e.b, &e.c, t);
    }

    /// Subtracts the point `(a, b, c)`, whose scaling `self.z` already carries.
    #[inline(always)]
    fn sub_scaled_niels(
        &mut self,
        ea: &FieldElement,
        eb: &FieldElement,
        ec: &FieldElement,
        t: ExtendedT,
    ) {
        let d = self;
        let b = d.y.sub_nr(&d.x); // 3+e
        let a = eb.mul(&b);
        let b = d.x.add_nr(&d.y); // 2+e
        let y = ea.mul(&b);
        let x = ec.mul(&d.t);
        let c = a.add_nr(&y); // 2+e
        let b = y.sub_nr(&a); // 3+e
        let y = d.z.add_nr(&x); // 2+e
        let a = d.z.sub_nr(&x); // 3+e
        d.z = a.mul(&y);
        d.x = y.mul(&b);
        d.y = a.mul(&c);
        if t == ExtendedT::Compute {
            d.t = b.mul(&c);
        }
    }

    fn add_pniels_to_pt(&mut self, pn: &PNiels, t: ExtendedT) {
        self.z = self.z.mul(&pn.z);
        self.add_scaled_niels(&pn.a, &pn.b, &pn.c, t);
    }

    fn sub_pniels_from_pt(&mut self, pn: &PNiels, t: ExtendedT) {
        self.z = self.z.mul(&pn.z);
        self.sub_scaled_niels(&pn.a, &pn.b, &pn.c, t);
    }

    /// Returns the odd multiples `b, 3b, 5b, ...` of `b`.
    fn prepare_fixed_window<const NTABLE: usize>(b: &Self) -> [PNiels; NTABLE] {
        let mut tmp = b.point_double_internal(ExtendedT::Compute);
        let mut pn = tmp.pt_to_pniels();
        let mut multiples = [b.pt_to_pniels(); NTABLE];
        tmp = *b;
        for multiple in multiples.iter_mut().skip(1) {
            tmp.add_pniels_to_pt(&pn, ExtendedT::Compute);
            *multiple = tmp.pt_to_pniels();
        }

        decaf_bzero!(pn, tmp);
        multiples
    }

    /// Returns `scalar * self`.
    pub fn point_scalarmul(&self, scalar: &Scalar) -> Self {
        const WINDOW: usize = DECAF_WINDOW_BITS;
        const NTABLE: usize = 1 << (WINDOW - 1);

        let mut scalar1x = scalar.recode(&POINT_SCALARMUL_ADJUSTMENT);

        // Set up a precomputed table with odd multiples of b.
        let mut multiples: [PNiels; NTABLE] = Self::prepare_fixed_window(self);
        let mut pn: PNiels;

        // Initialize.
        let mut tmp = Self::IDENTITY;
        let mut first = true;
        let mut i = SCALAR_BITS - ((SCALAR_BITS - 1) % WINDOW) - 1;

        loop {
            // Fetch another block of bits
            let (bits, inv) = fixed_window(&scalar1x, i);

            // Add in from table. Compute t only on last iteration.
            pn = constant_time_lookup(&multiples, bits);
            pn.cond_neg_niels(inv);
            if first {
                tmp = Self::pniels_to_pt(&pn);
                first = false;
            } else {
                // Using Hisil et al's lookahead method instead of extensible here
                // for no particular reason. Double WINDOW times, but only compute t on
                // the last one.
                for _ in 0..WINDOW - 1 {
                    tmp.double_in_place(ExtendedT::Skip);
                }
                tmp.double_in_place(ExtendedT::Compute);
                tmp.add_pniels_to_pt(&pn, ExtendedT::skip_if(i != 0));
            }

            if i < WINDOW {
                break;
            }
            i -= WINDOW;
        }

        // Write out the answer
        let a = tmp;

        decaf_bzero!(scalar1x, pn, multiples, tmp);
        a
    }

    /// Returns `scalarb * self + scalarc * c`.
    pub fn point_double_scalarmul(&self, scalarb: &Scalar, c: &Self, scalarc: &Scalar) -> Self {
        const WINDOW: usize = DECAF_WINDOW_BITS;
        const NTABLE: usize = 1 << (WINDOW - 1);

        let mut scalar1x = scalarb.recode(&POINT_SCALARMUL_ADJUSTMENT);
        let mut scalar2x = scalarc.recode(&POINT_SCALARMUL_ADJUSTMENT);

        // Set up a precomputed table with odd multiples of b.
        let mut multiples1: [PNiels; NTABLE] = Self::prepare_fixed_window(self);
        let mut multiples2: [PNiels; NTABLE] = Self::prepare_fixed_window(c);
        let mut pn: PNiels;

        // Initialize.
        let mut tmp = Self::IDENTITY;
        let mut first = true;
        let mut i = SCALAR_BITS - ((SCALAR_BITS - 1) % WINDOW) - 1;

        loop {
            // Fetch another block of bits
            let (bits1, inv1) = fixed_window(&scalar1x, i);
            let (bits2, inv2) = fixed_window(&scalar2x, i);

            // Add in from table. Compute t only on last iteration.
            pn = constant_time_lookup(&multiples1, bits1);
            pn.cond_neg_niels(inv1);
            if first {
                tmp = Self::pniels_to_pt(&pn);
                first = false;
            } else {
                // Using Hisil et al's lookahead method instead of extensible here
                // for no particular reason. Double WINDOW times, but only compute t on
                // the last one.
                for _ in 0..WINDOW - 1 {
                    tmp.double_in_place(ExtendedT::Skip);
                }
                tmp.double_in_place(ExtendedT::Compute);
                tmp.add_pniels_to_pt(&pn, ExtendedT::Compute);
            }
            pn = constant_time_lookup(&multiples2, bits2);
            pn.cond_neg_niels(inv2);
            tmp.add_pniels_to_pt(&pn, ExtendedT::skip_if(i != 0));

            if i < WINDOW {
                break;
            }
            i -= WINDOW;
        }

        // Write out the answer
        let a = tmp;

        decaf_bzero!(scalar1x, scalar2x, pn, multiples1, multiples2, tmp);
        a
    }

    /// Returns `scalar1 * self` and `scalar2 * self`.
    pub fn point_dual_scalarmul(&self, scalar1: &Scalar, scalar2: &Scalar) -> (Self, Self) {
        const WINDOW: usize = DECAF_WINDOW_BITS;
        const NTABLE: usize = 1 << (WINDOW - 1);

        let mut scalar1x = scalar1.recode(&POINT_SCALARMUL_ADJUSTMENT);
        let mut scalar2x = scalar2.recode(&POINT_SCALARMUL_ADJUSTMENT);

        // Set up a precomputed table with odd multiples of b.
        let mut multiples1 = [Self::IDENTITY; NTABLE];
        let mut multiples2 = [Self::IDENTITY; NTABLE];
        let mut working = *self;
        let mut tmp: Self;
        let mut pn = PNiels::ZERO;

        for i in (0..SCALAR_BITS).step_by(WINDOW) {
            if i != 0 {
                for _ in 0..WINDOW - 1 {
                    working.double_in_place(ExtendedT::Skip);
                }
                working.double_in_place(ExtendedT::Compute);
            }

            // Fetch another block of bits
            let (bits1, inv1) = fixed_window(&scalar1x, i);
            let (bits2, inv2) = fixed_window(&scalar2x, i);

            pn = working.pt_to_pniels();

            tmp = constant_time_lookup(&multiples1, bits1);
            pn.cond_neg_niels(inv1);
            tmp.add_pniels_to_pt(&pn, ExtendedT::Compute);
            constant_time_insert(&mut multiples1, &tmp, bits1);

            tmp = constant_time_lookup(&multiples2, bits2);
            pn.cond_neg_niels(inv1 ^ inv2);
            tmp.add_pniels_to_pt(&pn, ExtendedT::Compute);
            constant_time_insert(&mut multiples2, &tmp, bits2);
        }

        working = multiples1[NTABLE - 1];
        tmp = multiples2[NTABLE - 1];

        for i in (2..NTABLE).rev() {
            multiples1[i - 1] = multiples1[i - 1].point_add(&multiples1[i]);
            multiples2[i - 1] = multiples2[i - 1].point_add(&multiples2[i]);
            working = working.point_add(&multiples1[i - 1]);
            tmp = tmp.point_add(&multiples2[i - 1]);
        }

        multiples1[0] = multiples1[0].point_add(&multiples1[1]);
        multiples2[0] = multiples2[0].point_add(&multiples2[1]);
        working.double_in_place(ExtendedT::Compute);
        tmp.double_in_place(ExtendedT::Compute);
        let a1 = working.point_add(&multiples1[0]);
        let a2 = tmp.point_add(&multiples2[0]);

        decaf_bzero!(scalar1x, scalar2x, pn, multiples1, multiples2, tmp, working);
        (a1, a2)
    }

    /// Returns `self` plus the point of order two, the same element of the Decaf448 group.
    pub fn point_debugging_torque(&self) -> Self {
        Self {
            x: FieldElement::ZERO.sub(&self.x),
            y: FieldElement::ZERO.sub(&self.y),
            z: self.z,
            t: self.t,
        }
    }

    /// Returns `self` with its coordinates scaled by `factor`, or by one if `factor` is zero.
    pub fn point_debugging_pscale(&self, factor: &[u8; SER_BYTES]) -> Self {
        // NB this means you'll never pscale by negative numbers for p521
        let gfac = FieldElement::deserialize_reduce(factor);
        let gfac = FieldElement::cond_sel(&gfac, &FieldElement::ONE, gfac.eq(&FieldElement::ZERO));
        Self {
            x: self.x.mul(&gfac),
            y: self.y.mul(&gfac),
            z: self.z.mul(&gfac),
            t: self.t.mul(&gfac),
        }
    }

    /// Returns the comb tables of `base`.
    pub fn precompute(base: &Self) -> Precomputed {
        const N: usize = COMBS_N;
        const T: usize = COMBS_T;
        const S: usize = COMBS_S;
        const _: () = assert!(N * T * S >= SCALAR_BITS);

        let mut working = *base;
        let mut start = *base;
        let mut doubles = [Self::IDENTITY; T - 1];
        let mut table = [base.pt_to_pniels(); N << (T - 1)];

        // Compute n tables
        for i in 0..N {
            // Doubling phase
            for j in 0..T {
                if j != 0 {
                    start = start.point_add(&working);
                } else {
                    start = working;
                }

                if j == T - 1 && i == N - 1 {
                    break;
                }

                working.double_in_place(ExtendedT::Compute);
                if j < T - 1 {
                    doubles[j] = working;
                }

                for k in 0..S - 1 {
                    working.double_in_place(ExtendedT::skip_if(k < S - 2));
                }
            }

            // Gray-code phase
            let mut j = 0;
            loop {
                let gray = j ^ (j >> 1);
                let idx = (((i + 1) << (T - 1)) - 1) ^ gray;

                table[idx] = start.pt_to_pniels();

                if j >= (1 << (T - 1)) - 1 {
                    break;
                }
                let mut delta = (j + 1) ^ ((j + 1) >> 1) ^ gray;

                let mut k = 0;
                while delta > 1 {
                    delta >>= 1;
                    k += 1;
                }

                if gray & (1 << k) != 0 {
                    start = start.point_add(&doubles[k]);
                } else {
                    start = start.point_sub(&doubles[k]);
                }
                j += 1;
            }
        }

        let out = Precomputed {
            table: batch_normalize_niels(&table),
        };

        decaf_bzero!(table, working, start, doubles);
        out
    }

    /// Returns `scalar` times the point of `table`.
    pub fn precomputed_scalarmul(table: &Precomputed, scalar: &Scalar) -> Self {
        const N: usize = COMBS_N;
        const T: usize = COMBS_T;
        const S: usize = COMBS_S;

        let mut scalar1x = scalar.recode(&PRECOMPUTED_SCALARMUL_ADJUSTMENT);
        let mut ni = Niels::ZERO;

        let mut out = Self::IDENTITY;

        for i in (0..S).rev() {
            if i != S - 1 {
                out.double_in_place(ExtendedT::Compute);
            }

            for j in 0..N {
                let mut tab: Word = 0;

                for k in 0..T {
                    let bit = i + S * (k + j * T);
                    if bit < SCALAR_BITS {
                        tab |= ((scalar1x.limbs()[bit / WBITS] >> (bit % WBITS)) & 1) << k;
                    }
                }

                let invert = (tab >> (T - 1)).wrapping_sub(1);
                tab ^= invert;
                tab &= (1 << (T - 1)) - 1;

                let combs = &table.table[j << (T - 1)..(j + 1) << (T - 1)];
                ni = constant_time_lookup(combs, tab);

                ni.cond_neg_niels(Choice::from((invert & 1) as u8));
                if i != S - 1 || j != 0 {
                    out.add_niels_to_pt(&ni, ExtendedT::skip_if(j == N - 1 && i != 0));
                } else {
                    out = Self::niels_to_pt(&ni);
                }
            }
        }

        decaf_bzero!(ni, scalar1x);
        out
    }

    /// Returns `b` if `pick_b` is set, and `a` otherwise.
    pub fn point_cond_sel(a: &Self, b: &Self, pick_b: Choice) -> Self {
        Self::conditional_select(a, b, pick_b)
    }

    /// Returns the encoding of `scalar` times the point encoded in `base`, and whether `base`
    /// is valid. For an invalid `base`, the generator stands in.
    pub fn direct_scalarmul(
        base: &[u8; SER_BYTES],
        scalar: &Scalar,
        identity: Identity,
    ) -> CtOption<[u8; SER_BYTES]> {
        let basep = Self::point_decode(base, identity);
        let succ = basep.is_some();
        let basep = basep.unwrap_or(Self::BASE);
        let mut basep = basep.point_scalarmul(scalar);
        let encoded = basep.point_encode();
        decaf_bzero!(basep);
        CtOption::new(encoded, succ)
    }

    /// Returns the Ed448 encoding of `4 * self`, mapped to Ed448-Goldilocks.
    pub fn point_mul_by_ratio_and_encode_like_eddsa(&self) -> EddsaPoint {
        // The point is now on the twisted curve. Move it to untwisted.
        let q = self;

        // 4-isogeny: 2xy/(y^+x^2), (y^2-x^2)/(2z^2-y^2+x^2)
        let mut x = q.x.sqr();
        let mut t = q.y.sqr();
        let mut u = x.add(&t);
        let mut z = q.y.add(&q.x);
        let mut y = z.sqr();
        y = y.sub(&u);
        z = t.sub(&x);
        x = q.z.sqr();
        t = x.add(&x);
        t = t.sub(&z);
        x = t.mul(&y);
        y = z.mul(&u);
        z = u.mul(&t);

        // Affinize
        z = z.invert();
        t = x.mul(&z);
        x = y.mul(&z);

        // Encode
        let mut enc = [0; DECAF_EDDSA_448_PUBLIC_BYTES];
        let (ser, last) = enc.split_at_mut(SER_BYTES);
        ser.copy_from_slice(&x.serialize());
        last[0] |= 0x80 & t.lobit().unwrap_u8().wrapping_neg();

        decaf_bzero!(x, y, z, t, u);
        EddsaPoint(enc)
    }

    /// Returns the point with the given Ed448 encoding, mapped to the twisted curve, and
    /// whether the encoding is valid.
    pub fn point_decode_like_eddsa_and_mul_by_ratio(enc: &EddsaPoint) -> CtOption<Self> {
        let mut enc2 = enc.0;

        let low = !(enc2[DECAF_EDDSA_448_PRIVATE_BYTES - 1] & 0x80).ct_eq(&0);
        enc2[DECAF_EDDSA_448_PRIVATE_BYTES - 1] &= !0x80;

        let mut ser = [0; SER_BYTES];
        ser.copy_from_slice(&enc2[..SER_BYTES]);
        let y = FieldElement::deserialize(&ser);
        let mut succ = y.is_some();
        let y = y.unwrap_or(FieldElement::ZERO);
        succ &= enc2[DECAF_EDDSA_448_PRIVATE_BYTES - 1].ct_eq(&0);

        let x = y.sqr();
        // num = 1-y^2
        let z = FieldElement::ONE.sub(&x);
        // dy^2
        let t = x.mulw::<{ EDWARDS_D }>();
        // denom = 1-dy^2 or 1-d + dy^2
        let t = FieldElement::ONE.sub(&t);

        let x = z.mul(&t);
        // 1/sqrt(num * denom)
        let InverseSquareRoot { root: t, is_square } = x.isr();
        succ &= is_square;

        // sqrt(num / denom)
        let x = t.mul(&z);
        let x = x.cond_neg(x.lobit() ^ low);
        let z = FieldElement::ONE;

        // 4-isogeny 2xy/(y^2-ax^2), (y^2+ax^2)/(2-y^2-ax^2)
        let mut c = x.sqr();
        let mut a = y.sqr();
        let mut d = c.add(&a);
        let t = y.add(&x);
        let mut b = t.sqr();
        b = b.sub(&d);
        let t = a.sub(&c);
        let x = z.sqr();
        let z = x.add(&x);
        a = z.sub(&d);
        let p = Self {
            x: a.mul(&b),
            z: t.mul(&a),
            y: t.mul(&d),
            t: b.mul(&d),
        };

        decaf_bzero!(a, b, c, d, enc2);

        debug_assert!(bool::from(p.point_valid() | !succ));
        CtOption::new(p, succ)
    }

    /// Returns the X448 encoding of `2 * self`, mapped to Curve448.
    pub fn point_mul_by_ratio_and_encode_like_x448(&self) -> XCoordinate {
        let q = self;
        // 1/x
        let mut t = q.x.invert();
        // y/x
        let mut z = t.mul(&q.y);
        // (y/x)^2
        let mut y = z.sqr();
        let out = XCoordinate(y.serialize());

        decaf_bzero!(t, z, y);
        out
    }

    /// Returns the odd multiples `working, 3 * working, ...`, `2^tbits` of them.
    fn prepare_wnaf_table<const TBITS: usize, const N: usize>(working: &Self) -> [PNiels; N] {
        const { assert!(N == 1 << TBITS) };
        let tbits = TBITS;
        let mut output = [working.pt_to_pniels(); N];

        if tbits == 0 {
            return output;
        }

        let mut tmp = working.point_double();
        let mut twop = tmp.pt_to_pniels();

        tmp.add_pniels_to_pt(&output[0], ExtendedT::Compute);
        output[1] = tmp.pt_to_pniels();

        for entry in output.iter_mut().skip(2) {
            tmp.add_pniels_to_pt(&twop, ExtendedT::Compute);
            *entry = tmp.pt_to_pniels();
        }

        decaf_bzero!(twop, tmp);
        output
    }

    /// Returns the odd multiples 1 to 63 of `base` with `z = 1`.
    #[cfg(test)]
    fn precompute_wnafs(base: &Self) -> [Niels; 1 << DECAF_WNAF_FIXED_TABLE_BITS] {
        let mut tmp = Self::prepare_wnaf_table::<
            DECAF_WNAF_FIXED_TABLE_BITS,
            { 1 << DECAF_WNAF_FIXED_TABLE_BITS },
        >(base);
        let out = batch_normalize_niels(&tmp);

        decaf_bzero!(tmp);
        out
    }

    /// Returns `scalar1 * BASE + scalar2 * base2`. The time depends on all inputs.
    pub fn base_double_scalarmul_non_secret(
        scalar1: &Scalar,
        base2: &Self,
        scalar2: &Scalar,
    ) -> Self {
        const TABLE_BITS_VAR: usize = DECAF_WNAF_VAR_TABLE_BITS;
        const TABLE_BITS_PRE: usize = DECAF_WNAF_FIXED_TABLE_BITS;
        const NVAR: usize = SCALAR_BITS / (TABLE_BITS_VAR + 1) + 3;
        const NPRE: usize = SCALAR_BITS / (TABLE_BITS_PRE + 1) + 3;

        let (mut control_pre, ncb_pre) = recode_wnaf::<TABLE_BITS_PRE, NPRE>(scalar1);
        let (mut control_var, ncb_var) = recode_wnaf::<TABLE_BITS_VAR, NVAR>(scalar2);

        let mut precmp_var =
            Self::prepare_wnaf_table::<TABLE_BITS_VAR, { 1 << TABLE_BITS_VAR }>(base2);
        let wnaf_base = &tables::PRECOMPUTED_WNAF;

        let (mut contp, mut contv) = (0, 0);
        let mut i = control_var[0].power;
        let mut combo;

        // libdecaf tests only `i < 0` here, and so returns the identity whenever `scalar2` is
        // zero, whatever `scalar1` is.
        if i < 0 && control_pre[0].power < 0 {
            return Self::IDENTITY;
        } else if i > control_pre[0].power {
            combo = Self::pniels_to_pt(&precmp_var[(control_var[0].addend >> 1) as usize]);
            contv += 1;
        } else if i == control_pre[0].power && i >= 0 {
            combo = Self::pniels_to_pt(&precmp_var[(control_var[0].addend >> 1) as usize]);
            combo.add_niels_to_pt(
                &wnaf_base[(control_pre[0].addend >> 1) as usize],
                ExtendedT::skip_if(i != 0),
            );
            contv += 1;
            contp += 1;
        } else {
            i = control_pre[0].power;
            combo = Self::niels_to_pt(&wnaf_base[(control_pre[0].addend >> 1) as usize]);
            contp += 1;
        }

        i -= 1;
        while i >= 0 {
            let cv = i == control_var[contv].power;
            let cp = i == control_pre[contp].power;
            combo.double_in_place(ExtendedT::skip_if(i != 0 && !(cv || cp)));

            if cv {
                let addend = control_var[contv].addend;
                debug_assert!(addend != 0);

                if addend > 0 {
                    combo.add_pniels_to_pt(
                        &precmp_var[(addend >> 1) as usize],
                        ExtendedT::skip_if(i != 0 && !cp),
                    );
                } else {
                    combo.sub_pniels_from_pt(
                        &precmp_var[(-addend >> 1) as usize],
                        ExtendedT::skip_if(i != 0 && !cp),
                    );
                }
                contv += 1;
            }

            if cp {
                let addend = control_pre[contp].addend;
                debug_assert!(addend != 0);

                if addend > 0 {
                    combo.add_niels_to_pt(
                        &wnaf_base[(addend >> 1) as usize],
                        ExtendedT::skip_if(i != 0),
                    );
                } else {
                    combo.sub_niels_from_pt(
                        &wnaf_base[(-addend >> 1) as usize],
                        ExtendedT::skip_if(i != 0),
                    );
                }
                contp += 1;
            }
            i -= 1;
        }

        debug_assert!(contv == ncb_var);
        debug_assert!(contp == ncb_pre);

        decaf_bzero!(control_var, control_pre, precmp_var);
        combo
    }

    /// Returns whether `scalar1 * BASE + scalar2 * base2` and `base3` are the same element of
    /// the Decaf448 group. The time depends on all inputs.
    ///
    /// `base2` and `base3` must lie in the subgroup of order `2l`, as every decoded point does.
    /// For a point with a part of order four the answer can be wrong.
    ///
    /// libdecaf has no such function. It follows Antipa and others (2005), section 4, and
    /// `verify_helper_vartime` of crrl.
    pub fn base_double_scalarmul_eq_non_secret(
        scalar1: &Scalar,
        base2: &Self,
        scalar2: &Scalar,
        base3: &Self,
    ) -> bool {
        let split = lattice::split_non_secret(scalar2);
        Self::eq_with_split_non_secret(scalar1, base2, scalar2, base3, split)
    }

    /// Returns the result of [`Self::base_double_scalarmul_eq_non_secret`], given the two
    /// halves of `scalar2`, or by the full multiplication if there are none.
    fn eq_with_split_non_secret(
        scalar1: &Scalar,
        base2: &Self,
        scalar2: &Scalar,
        base3: &Self,
        split: Option<(lattice::ShortInteger, lattice::ShortInteger)>,
    ) -> bool {
        const TABLE_BITS_VAR: usize = DECAF_WNAF_VAR_TABLE_BITS;
        const TABLE_BITS_PRE: usize = DECAF_WNAF_FIXED_TABLE_BITS;
        const NVAR: usize = SCALAR_BITS / (TABLE_BITS_VAR + 1) + 3;
        const NPRE: usize = SCALAR_BITS / (TABLE_BITS_PRE + 1) + 3;

        // `scalar2 = c0 / c1`, so `c1` times the difference of the two sides is `combo` below.
        // `c1` is not zero and the group has prime order, so only a difference of zero gives zero.
        let Some((c0, c1)) = split else {
            let sum = Self::base_double_scalarmul_non_secret(scalar1, base2, scalar2);
            return bool::from(sum.point_eq(base3));
        };
        let mut scalar_pre = scalar1.mul(&c1.abs);
        let (mut point2, mut point3) = (*base2, *base3);
        if c0.is_negative {
            point2 = point2.point_negate();
        }
        if c1.is_negative {
            scalar_pre = Scalar::ZERO.sub(&scalar_pre);
        } else {
            point3 = point3.point_negate();
        }

        let (mut control_pre, _) = recode_wnaf::<TABLE_BITS_PRE, NPRE>(&scalar_pre);
        let (mut control2, _) = recode_wnaf::<TABLE_BITS_VAR, NVAR>(&c0.abs);
        let (mut control3, _) = recode_wnaf::<TABLE_BITS_VAR, NVAR>(&c1.abs);

        let mut precmp2 =
            Self::prepare_wnaf_table::<TABLE_BITS_VAR, { 1 << TABLE_BITS_VAR }>(&point2);
        let mut precmp3 =
            Self::prepare_wnaf_table::<TABLE_BITS_VAR, { 1 << TABLE_BITS_VAR }>(&point3);
        let wnaf_base = &tables::PRECOMPUTED_WNAF;
        let wnaf_split = &tables::PRECOMPUTED_WNAF_225;

        // The digits of the generator from bit 225 on come first, and multiply
        // `2^225 * BASE`. The end marker stops the search.
        let (mut cont2, mut cont3, mut conth, mut contl) = (0, 0, 0, 0);
        while control_pre[contl].power >= WNAF_SPLIT_BITS {
            contl += 1;
        }

        let top = control2[0]
            .power
            .max(control3[0].power)
            .max(control_pre[0].power - WNAF_SPLIT_BITS)
            .max(control_pre[contl].power);
        let mut combo = Self::IDENTITY;
        let mut i = top;
        while i >= 0 {
            let c2 = i == control2[cont2].power;
            let c3 = i == control3[cont3].power;
            let ch = i + WNAF_SPLIT_BITS == control_pre[conth].power;
            let cl = i == control_pre[contl].power;
            combo.double_in_place(ExtendedT::skip_if(i != 0 && !(c2 || c3 || ch || cl)));

            if c2 {
                let addend = control2[cont2].addend;
                let t = ExtendedT::skip_if(i != 0 && !(c3 || ch || cl));
                if addend > 0 {
                    combo.add_pniels_to_pt(&precmp2[(addend >> 1) as usize], t);
                } else {
                    combo.sub_pniels_from_pt(&precmp2[(-addend >> 1) as usize], t);
                }
                cont2 += 1;
            }

            if c3 {
                let addend = control3[cont3].addend;
                let t = ExtendedT::skip_if(i != 0 && !(ch || cl));
                if addend > 0 {
                    combo.add_pniels_to_pt(&precmp3[(addend >> 1) as usize], t);
                } else {
                    combo.sub_pniels_from_pt(&precmp3[(-addend >> 1) as usize], t);
                }
                cont3 += 1;
            }

            if ch {
                let addend = control_pre[conth].addend;
                let t = ExtendedT::skip_if(i != 0 && !cl);
                if addend > 0 {
                    combo.add_niels_to_pt(&wnaf_split[(addend >> 1) as usize], t);
                } else {
                    combo.sub_niels_from_pt(&wnaf_split[(-addend >> 1) as usize], t);
                }
                conth += 1;
            }

            if cl {
                let addend = control_pre[contl].addend;
                let t = ExtendedT::skip_if(i != 0);
                if addend > 0 {
                    combo.add_niels_to_pt(&wnaf_base[(addend >> 1) as usize], t);
                } else {
                    combo.sub_niels_from_pt(&wnaf_base[(-addend >> 1) as usize], t);
                }
                contl += 1;
            }
            i -= 1;
        }

        debug_assert!(control2[cont2].power < 0 && control3[cont3].power < 0);
        debug_assert!(control_pre[conth].power < WNAF_SPLIT_BITS && control_pre[contl].power < 0);
        debug_assert!(bool::from(combo.point_valid()));

        decaf_bzero!(control_pre, control2, control3, precmp2, precmp3);
        bool::from(combo.point_eq(&Self::IDENTITY))
    }

    /// Returns whether `self` and `q` are the same element of the Decaf448 group.
    pub fn point_eq(&self, q: &Self) -> Choice {
        // equality mod 2-torsion compares x/y
        let p = self;
        let a = p.y.mul(&q.x);
        let b = q.y.mul(&p.x);
        a.eq(&b)
    }

    /// Returns whether `self` is on the curve with consistent coordinates.
    pub fn point_valid(&self) -> Choice {
        let p = self;
        let a = p.x.mul(&p.y);
        let b = p.z.mul(&p.t);
        let mut out = a.eq(&b);
        let a = p.x.sqr();
        let b = p.y.sqr();
        let a = b.sub(&a);
        let b = p.t.sqr();
        let c = b.mulw::<{ TWISTED_D }>();
        let b = p.z.sqr();
        let b = b.add(&c);
        out &= a.eq(&b);
        out &= !p.z.eq(&FieldElement::ZERO);
        out
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for Point {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
        self.t.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for Precomputed {
    fn zeroize(&mut self) {
        self.table.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for XPrivateKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for SmvtControl {
    fn zeroize(&mut self) {
        self.power.zeroize();
        self.addend.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for Niels {
    fn zeroize(&mut self) {
        self.a.zeroize();
        self.b.zeroize();
        self.c.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for PNiels {
    fn zeroize(&mut self) {
        self.a.zeroize();
        self.b.zeroize();
        self.c.zeroize();
        self.z.zeroize();
    }
}

/// The arithmetic an X448 ladder runs on, chosen at run time.
#[derive(Clone, Copy, Debug)]
enum Backend {
    /// Four field elements side by side in AVX2 registers.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    Avx2(Avx2),
    /// The field of this build, one element at a time.
    Portable,
}

impl Backend {
    /// Returns the fastest backend the processor supports.
    fn detect() -> Self {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Some(avx2) = Avx2::detect() {
            return Self::Avx2(avx2);
        }
        Self::Portable
    }
}

/// Returns the u-coordinate of `scalar` times the point with u-coordinate `base`, and whether
/// it is nonzero.
pub fn decaf_x448(base: &XCoordinate, scalar: &XPrivateKey) -> CtOption<XCoordinate> {
    match Backend::detect() {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Backend::Avx2(avx2) => decaf_x448_avx2(base, scalar, avx2),
        Backend::Portable => decaf_x448_portable(base, scalar),
    }
}

/// Returns [`decaf_x448`] by the four-way ladder of Nath and Sarkar, "Efficient 4-way
/// vectorizations of the Montgomery ladder" (ePrint 2020/378), Algorithm 7.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn decaf_x448_avx2(base: &XCoordinate, scalar: &XPrivateKey, avx2: Avx2) -> CtOption<XCoordinate> {
    let mut x1 = FieldElement::deserialize_reduce(&base.0);
    let (zero, one) = (FieldElement::ZERO, FieldElement::ONE);
    let mut ladder_base = FieldElementX4::new(&[zero, zero, one, x1], avx2);
    let mut state = FieldElementX4::new(&[one, zero, x1, one], avx2);
    let mut scratch = LadderScratch::new(avx2);

    let mut swap = Choice::from(0);

    for t in (0..X_PRIVATE_BITS).rev() {
        let mut sb = scalar.0[t / 8];

        // Scalar conditioning
        if t / 8 == 0 {
            sb &= COFACTOR.wrapping_neg();
        } else if t == X_PRIVATE_BITS - 1 {
            sb = 0xff;
        }

        let k_t = Choice::from((sb >> (t % 8)) & 1);

        state.cond_swap_pairs(swap ^ k_t);
        swap = k_t;
        state.ladder_step(&ladder_base, &mut scratch);
    }

    state.cond_swap_pairs(swap);
    let [mut x2, mut z2, mut x3, mut z3] = state.elements();
    z2 = z2.invert_fermat();
    x1 = x2.mul(&z2);
    let out = XCoordinate(x1.serialize());
    let nz = !x1.eq(&FieldElement::ZERO);

    decaf_bzero!(x1, x2, z2, x3, z3, ladder_base, state, scratch);
    CtOption::new(out, nz)
}

/// Returns [`decaf_x448`] by the ladder of libdecaf, one field element at a time.
fn decaf_x448_portable(base: &XCoordinate, scalar: &XPrivateKey) -> CtOption<XCoordinate> {
    // The field fills its bytes, so no bit of the input x-coordinate is masked off.
    let mut x1 = FieldElement::deserialize_reduce(&base.0);
    let mut x2 = FieldElement::ONE;
    let mut z2 = FieldElement::ZERO;
    let mut x3 = x1;
    let mut z3 = FieldElement::ONE;
    let mut t1 = FieldElement::ZERO;
    let mut t2 = FieldElement::ZERO;

    let mut swap = Choice::from(0);

    for t in (0..X_PRIVATE_BITS).rev() {
        let mut sb = scalar.0[t / 8];

        // Scalar conditioning
        if t / 8 == 0 {
            sb &= COFACTOR.wrapping_neg();
        } else if t == X_PRIVATE_BITS - 1 {
            sb = 0xff;
        }

        let k_t = Choice::from((sb >> (t % 8)) & 1);

        swap ^= k_t;
        FieldElement::cond_swap(&mut x2, &mut x3, swap);
        FieldElement::cond_swap(&mut z2, &mut z3, swap);
        swap = k_t;

        t1 = x2.add_nr(&z2); // A = x2 + z2, 2+e
        t2 = x2.sub_nr(&z2); // B = x2 - z2, 3+e
        z2 = x3.sub_nr(&z3); // D = x3 - z3, 3+e
        x2 = t1.mul(&z2); // DA
        z2 = z3.add_nr(&x3); // C = x3 + z3, 2+e
        x3 = t2.mul(&z2); // CB
        z3 = x2.sub_nr(&x3); // DA-CB, 3+e
        z2 = z3.sqr(); // (DA-CB)^2
        z3 = x1.mul(&z2); // z3 = x1(DA-CB)^2
        z2 = x2.add_nr(&x3); // (DA+CB), 2+e
        x3 = z2.sqr(); // x3 = (DA+CB)^2

        z2 = t1.sqr(); // AA = A^2
        t1 = t2.sqr(); // BB = B^2
        x2 = z2.mul(&t1); // x2 = AA*BB
        t2 = z2.sub_nr(&t1); // E = AA-BB, 3+e

        t1 = t2.mulw::<{ -EDWARDS_D }>(); // E*-d = a24*E
        t1 = t1.add_nr(&z2); // AA + a24*E, 2+e
        z2 = t2.mul(&t1); // z2 = E(AA+a24*E)
    }

    // Finish
    FieldElement::cond_swap(&mut x2, &mut x3, swap);
    FieldElement::cond_swap(&mut z2, &mut z3, swap);
    // The binary GCD is faster alone, but with it the ladder above runs 7% slower on an Apple
    // M4, for a reason not yet found. The chain keeps every machine at its earlier speed.
    z2 = z2.invert_fermat();
    x1 = x2.mul(&z2);
    let out = XCoordinate(x1.serialize());
    let nz = !x1.eq(&FieldElement::ZERO);

    decaf_bzero!(x1, x2, z2, x3, z3, t1, t2);
    CtOption::new(out, nz)
}

/// Returns the X448 public key of the point with the given Ed448 encoding.
pub fn decaf_ed448_convert_public_key_to_x448(ed: &EddsaPoint) -> XCoordinate {
    let mut ser = [0; SER_BYTES];
    ser.copy_from_slice(&ed.0[..SER_BYTES]);
    let mut y = FieldElement::deserialize_reduce(&ser);

    // u = y^2 * (1-dy^2) / (1-y^2)
    let mut n = y.sqr(); // y^2
    let mut d = FieldElement::ONE.sub(&n); // 1-y^2
    d = d.invert(); // 1/(1-y^2)
    y = n.mul(&d); // y^2 / (1-y^2)
    d = n.mulw::<{ EDWARDS_D }>(); // dy^2
    d = FieldElement::ONE.sub(&d); // 1-dy^2
    n = y.mul(&d); // y^2 * (1-dy^2) / (1-y^2)
    let x = XCoordinate(n.serialize());

    decaf_bzero!(y, n, d);
    x
}

/// Returns the X448 public key of `scalar`.
pub fn decaf_x448_generate_key(scalar: &XPrivateKey) -> XCoordinate {
    decaf_x448_derive_public_key(scalar)
}

/// Returns the X448 public key of `scalar`.
pub fn decaf_x448_derive_public_key(scalar: &XPrivateKey) -> XCoordinate {
    // Scalar conditioning
    let mut scalar2 = scalar.0;
    scalar2[0] &= COFACTOR.wrapping_neg();

    scalar2[X_PRIVATE_BYTES - 1] &= !(0xffu8 << ((X_PRIVATE_BITS + 7) % 8));
    scalar2[X_PRIVATE_BYTES - 1] |= 1 << ((X_PRIVATE_BITS + 7) % 8);

    let mut the_scalar = Scalar::decode_long(&scalar2);
    #[cfg(feature = "zeroize")]
    zeroize::Zeroize::zeroize(&mut scalar2);

    // Compensate for the encoding ratio
    let mut i = 1;
    while i < DECAF_X448_ENCODE_RATIO {
        the_scalar = the_scalar.halve();
        i <<= 1;
    }
    let mut p = Point::precomputed_scalarmul(&Precomputed::BASE, &the_scalar);
    let out = p.point_mul_by_ratio_and_encode_like_x448();

    decaf_bzero!(the_scalar, p);
    out
}

#[cfg(test)]
mod tests;
