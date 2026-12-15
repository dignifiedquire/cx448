//! Points of the twisted Edwards curve `-x^2 + y^2 = 1 + d * x^2 * y^2` with `d = -39082`,
//! which is 2-isogenous to Ed448-Goldilocks, and the Decaf448 group on it.
//!
//! The functions follow `per_curve/decaf.tmpl.c` of libdecaf (Copyright (c) 2015-2016
//! Cryptography Research, Inc., MIT License), instantiated for `ed448goldilocks`, and keep
//! their names.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "the window arithmetic keeps a few low bits of a word, as the C source does"
)]

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use crate::{
    field::{FieldElement, SER_BYTES},
    scalar::{SCALAR_BITS, SCALAR_LIMBS, Scalar, Word},
};

/// The bits of a scalar limb.
const WBITS: usize = Word::BITS as usize;

/// The window of the variable-base multiplications.
const DECAF_WINDOW_BITS: usize = 5;

/// `d` of Ed448-Goldilocks.
const EDWARDS_D: i32 = -39081;

/// `d` of the twisted curve.
const TWISTED_D: i32 = EDWARDS_D - 1;

/// The absolute value of [`TWISTED_D`], which is negative.
const EFF_D: i32 = -TWISTED_D;

/// `2^450 - 1` modulo the group order.
const POINT_SCALARMUL_ADJUSTMENT: Scalar = Scalar::literal([
    0xc873_d6d5_4a7b_b0cf,
    0xe933_d8d7_23a7_0aad,
    0xbb12_4b65_129c_96fd,
    0x0000_0008_335d_c163,
    0,
    0,
    0,
]);

/// The square root of `-EDWARDS_D` below `p / 2`.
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

/// A point in extended coordinates, with `x * y = z * t`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Point {
    pub(crate) x: FieldElement,
    pub(crate) y: FieldElement,
    pub(crate) z: FieldElement,
    pub(crate) t: FieldElement,
}

/// A point as `(y - x, y + x, 2 * d * x * y)`, with `z = 1`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Niels {
    pub(crate) a: FieldElement,
    pub(crate) b: FieldElement,
    pub(crate) c: FieldElement,
}

/// A point as `(y - x, y + x, 2 * d * t)` and `2 * z`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PNiels {
    pub(crate) n: Niels,
    pub(crate) z: FieldElement,
}

impl Niels {
    /// Returns `-self` if `neg` is set, and `self` otherwise.
    pub(crate) fn cond_neg_niels(&self, neg: Choice) -> Self {
        let (mut a, mut b) = (self.a, self.b);
        FieldElement::cond_swap(&mut a, &mut b, neg);
        Self {
            a,
            b,
            c: self.c.cond_neg(neg),
        }
    }
}

impl ConditionallySelectable for Niels {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            a: FieldElement::cond_sel(&a.a, &b.a, choice),
            b: FieldElement::cond_sel(&a.b, &b.b, choice),
            c: FieldElement::cond_sel(&a.c, &b.c, choice),
        }
    }
}

impl ConditionallySelectable for PNiels {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            n: Niels::conditional_select(&a.n, &b.n, choice),
            z: FieldElement::cond_sel(&a.z, &b.z, choice),
        }
    }
}

/// Returns the entry of `table` at `idx`, reading every entry.
fn constant_time_lookup<T: ConditionallySelectable>(table: &[T], idx: Word) -> T {
    let mut out = table[0];
    for (j, entry) in table.iter().enumerate().skip(1) {
        out.conditional_assign(entry, (j as Word).ct_eq(&idx));
    }
    out
}

impl Point {
    /// The identity, `(0, 1)`.
    pub(crate) const IDENTITY: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ONE,
        z: FieldElement::ONE,
        t: FieldElement::ZERO,
    };

    /// The generator of the prime-order subgroup.
    pub(crate) const BASE: Self = Self {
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
    pub(crate) fn deisogenize(
        &self,
        toggle_s: Choice,
        toggle_altx: Choice,
        _toggle_rotation: Choice,
    ) -> (FieldElement, FieldElement, FieldElement) {
        let p = self;
        let t1 = p.x.add(&p.t);
        let t2 = p.x.sub(&p.t);
        // t3 = num
        let t3 = t1.mul(&t2);
        let t2 = p.x.sqr();
        let t1 = t2.mul(&t3);
        // -x^2 * (a-d) * num
        let t2 = t1.mulw(-1 - TWISTED_D);
        // t1 = isr
        let (t1, _) = t2.isr();
        // t2 = ratio
        let t2 = t1.mul(&t3);
        let t4 = t2.mul(&RISTRETTO_FACTOR);
        let negx = t4.lobit() ^ toggle_altx;
        let t2 = t2.cond_neg(negx);
        let t3 = t2.mul(&p.z);
        let t3 = t3.sub(&p.t);
        let t2 = t3.mul(&p.x);
        let t4 = t2.mulw(-1 - TWISTED_D);
        let s = t4.mul(&t1);
        let lobs = s.lobit();
        let s = s.cond_neg(lobs);
        let inv_el_m1 = p.x.cond_neg(!lobs ^ negx ^ toggle_s);
        let inv_el_m1 = inv_el_m1.add(&p.t);
        (s, t3, inv_el_m1)
    }

    /// Returns the Decaf448 encoding of `self`.
    pub(crate) fn point_encode(&self) -> [u8; SER_BYTES] {
        let zero = Choice::from(0);
        let (s, _, _) = self.deisogenize(zero, zero, zero);
        s.serialize()
    }

    /// Returns the point with the given Decaf448 encoding, and whether the encoding is valid.
    pub(crate) fn point_decode(ser: &[u8; SER_BYTES], allow_identity: Choice) -> (Self, Choice) {
        let (s, mut succ) = FieldElement::deserialize(ser, 0);
        succ &= allow_identity | !s.eq(&FieldElement::ZERO);
        succ &= !s.lobit();

        // s^2 = -as^2
        let s2 = s.sqr();
        // 1+as^2
        let den = FieldElement::ONE.sub(&s2);
        // 1-as^2
        let ynum = FieldElement::ONE.add(&s2);
        let num = s2.mulw(-4 * TWISTED_D);
        // tmp = den^2
        let tmp = den.sqr();
        // num = den^2 - 4*d*s^2
        let num = tmp.add(&num);
        // tmp2 = num*den^2
        let tmp2 = num.mul(&tmp);
        // isr = 1/sqrt(num*den^2)
        let (isr, is_square) = tmp2.isr();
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
        (p, succ)
    }

    /// Returns `self - r`.
    pub(crate) fn point_sub(&self, r: &Self) -> Self {
        let q = self;
        let b = q.y.sub_nr(&q.x); // 3+e
        let d = r.y.sub_nr(&r.x); // 3+e
        let c = r.y.add_nr(&r.x); // 2+e
        let a = c.mul(&b);
        let b = q.y.add_nr(&q.x); // 2+e
        let y = d.mul(&b);
        let b = r.t.mul(&q.t);
        let x = b.mulw(2 * EFF_D);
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
    pub(crate) fn point_add(&self, r: &Self) -> Self {
        let q = self;
        let b = q.y.sub_nr(&q.x); // 3+e
        let c = r.y.sub_nr(&r.x); // 3+e
        let d = r.y.add_nr(&r.x); // 2+e
        let a = c.mul(&b);
        let b = q.y.add_nr(&q.x); // 2+e
        let y = d.mul(&b);
        let b = r.t.mul(&q.t);
        let x = b.mulw(2 * EFF_D);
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

    /// Returns `2 * self`. With `before_double`, `t` is left for a doubling to ignore.
    fn point_double_internal(&self, before_double: bool) -> Self {
        let q = self;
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
        Self {
            x: a.mul(&b),
            z: t.mul(&a),
            y: t.mul(&d),
            t: if before_double { t } else { b.mul(&d) },
        }
    }

    /// Returns `2 * self`.
    pub(crate) fn point_double(&self) -> Self {
        self.point_double_internal(false)
    }

    /// Returns `-self`.
    pub(crate) fn point_negate(&self) -> Self {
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
            n: Niels {
                a: a.y.sub(&a.x),
                b: a.x.add(&a.y),
                c: a.t.mulw(2 * TWISTED_D),
            },
            z: a.z.add(&a.z),
        }
    }

    fn pniels_to_pt(d: &PNiels) -> Self {
        let eu = d.n.b.add(&d.n.a);
        let y = d.n.b.sub(&d.n.a);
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

    fn add_niels_to_pt(&mut self, e: &Niels, before_double: bool) {
        let d = self;
        let b = d.y.sub_nr(&d.x); // 3+e
        let a = e.a.mul(&b);
        let b = d.x.add_nr(&d.y); // 2+e
        let y = e.b.mul(&b);
        let x = e.c.mul(&d.t);
        let c = a.add_nr(&y); // 2+e
        let b = y.sub_nr(&a); // 3+e
        let y = d.z.sub_nr(&x); // 3+e
        let a = x.add_nr(&d.z); // 2+e
        d.z = a.mul(&y);
        d.x = y.mul(&b);
        d.y = a.mul(&c);
        if !before_double {
            d.t = b.mul(&c);
        }
    }

    fn sub_niels_from_pt(&mut self, e: &Niels, before_double: bool) {
        let d = self;
        let b = d.y.sub_nr(&d.x); // 3+e
        let a = e.b.mul(&b);
        let b = d.x.add_nr(&d.y); // 2+e
        let y = e.a.mul(&b);
        let x = e.c.mul(&d.t);
        let c = a.add_nr(&y); // 2+e
        let b = y.sub_nr(&a); // 3+e
        let y = d.z.add_nr(&x); // 2+e
        let a = d.z.sub_nr(&x); // 3+e
        d.z = a.mul(&y);
        d.x = y.mul(&b);
        d.y = a.mul(&c);
        if !before_double {
            d.t = b.mul(&c);
        }
    }

    fn add_pniels_to_pt(&mut self, pn: &PNiels, before_double: bool) {
        self.z = self.z.mul(&pn.z);
        self.add_niels_to_pt(&pn.n, before_double);
    }

    fn sub_pniels_from_pt(&mut self, pn: &PNiels, before_double: bool) {
        self.z = self.z.mul(&pn.z);
        self.sub_niels_from_pt(&pn.n, before_double);
    }

    /// Returns the odd multiples `b, 3b, 5b, ...` of `b`.
    fn prepare_fixed_window<const NTABLE: usize>(b: &Self) -> [PNiels; NTABLE] {
        let tmp = b.point_double_internal(false);
        let pn = tmp.pt_to_pniels();
        let mut multiples = [b.pt_to_pniels(); NTABLE];
        let mut tmp = *b;
        for multiple in multiples.iter_mut().skip(1) {
            tmp.add_pniels_to_pt(&pn, false);
            *multiple = tmp.pt_to_pniels();
        }
        multiples
    }

    /// Returns `scalar * self`.
    pub(crate) fn point_scalarmul(&self, scalar: &Scalar) -> Self {
        const WINDOW: usize = DECAF_WINDOW_BITS;
        const WINDOW_MASK: Word = (1 << WINDOW) - 1;
        const WINDOW_T_MASK: Word = WINDOW_MASK >> 1;
        const NTABLE: usize = 1 << (WINDOW - 1);

        let scalar1x = scalar.add(&POINT_SCALARMUL_ADJUSTMENT);
        let scalar1x = scalar1x.halve();

        // Set up a precomputed table with odd multiples of b.
        let multiples: [PNiels; NTABLE] = Self::prepare_fixed_window(self);

        // Initialize.
        let mut tmp = Self::IDENTITY;
        let mut first = true;
        let mut i = SCALAR_BITS - ((SCALAR_BITS - 1) % WINDOW) - 1;

        loop {
            // Fetch another block of bits
            let mut bits = scalar1x.0[i / WBITS] >> (i % WBITS);
            if i % WBITS >= WBITS - WINDOW && i / WBITS < SCALAR_LIMBS - 1 {
                bits ^= scalar1x.0[i / WBITS + 1] << (WBITS - (i % WBITS));
            }
            bits &= WINDOW_MASK;
            let inv = (bits >> (WINDOW - 1)).wrapping_sub(1);
            bits ^= inv;

            // Add in from table. Compute t only on last iteration.
            let mut pn = constant_time_lookup(&multiples, bits & WINDOW_T_MASK);
            pn.n = pn.n.cond_neg_niels(Choice::from((inv & 1) as u8));
            if first {
                tmp = Self::pniels_to_pt(&pn);
                first = false;
            } else {
                // Using Hisil et al's lookahead method instead of extensible here
                // for no particular reason. Double WINDOW times, but only compute t on
                // the last one.
                for _ in 0..WINDOW - 1 {
                    tmp = tmp.point_double_internal(true);
                }
                tmp = tmp.point_double_internal(false);
                tmp.add_pniels_to_pt(&pn, i != 0);
            }

            if i < WINDOW {
                break;
            }
            i -= WINDOW;
        }

        // Write out the answer
        tmp
    }

    /// Returns whether `self` and `q` are the same element of the Decaf448 group.
    pub(crate) fn point_eq(&self, q: &Self) -> Choice {
        // equality mod 2-torsion compares x/y
        let p = self;
        let a = p.y.mul(&q.x);
        let b = q.y.mul(&p.x);
        a.eq(&b)
    }

    /// Returns whether `self` is on the curve with consistent coordinates.
    pub(crate) fn point_valid(&self) -> Choice {
        let p = self;
        let a = p.x.mul(&p.y);
        let b = p.z.mul(&p.t);
        let mut out = a.eq(&b);
        let a = p.x.sqr();
        let b = p.y.sqr();
        let a = b.sub(&a);
        let b = p.t.sqr();
        let c = b.mulw(TWISTED_D);
        let b = p.z.sqr();
        let b = b.add(&c);
        out &= a.eq(&b);
        out &= !p.z.eq(&FieldElement::ZERO);
        out
    }
}

#[cfg(test)]
mod tests;
