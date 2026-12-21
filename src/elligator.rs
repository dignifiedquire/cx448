//! The Elligator 2 map onto the Decaf448 group and its inverse.
//!
//! The functions follow `per_curve/elligator.tmpl.c` of libdecaf (Copyright (c) 2015-2016
//! Cryptography Research, Inc., MIT License), instantiated for `ed448goldilocks`, and keep
//! their names.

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

use subtle::{Choice, CtOption};

use crate::{
    field::{FieldElement, InverseSquareRoot, SER_BYTES},
    point::Point,
};

/// `d` of Ed448-Goldilocks, RFC 8032, section 5.2.
const EDWARDS_D: i32 = -39081;

/// The choice among the preimages of a point under the Elligator map.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hint {
    /// The sign of the encoding `s` of the point.
    pub sgn_s: bool,
    /// Which of the two representatives of the point is inverted.
    pub sgn_altx: bool,
    /// The sign of the preimage.
    pub sgn_r0: bool,
}

impl Hint {
    /// Every hint.
    pub const ALL: [Self; 8] = {
        let mut all = [Self {
            sgn_s: false,
            sgn_altx: false,
            sgn_r0: false,
        }; 8];
        let mut i = 0;
        while i < 8 {
            all[i] = Self {
                sgn_s: i & 1 == 1,
                sgn_altx: i & 2 == 2,
                sgn_r0: i & 4 == 4,
            };
            i += 1;
        }
        all
    };
}

impl Point {
    /// Returns the point that the 56 bytes map to. Two inputs map to each point on average.
    pub fn point_from_hash_nonuniform(ser: &[u8; SER_BYTES]) -> Self {
        // The field fills its bytes, so no bit of the input is masked off.
        let r0 = FieldElement::deserialize_reduce(ser);
        let r0 = r0.strong_reduce();
        let a = r0.sqr();
        let r = a.mul_qnr();

        // Compute D@c := (dr+a-d)(dr-ar-d) with a=1
        let a = r.sub(&FieldElement::ONE);
        let b = a.mulw::<{ EDWARDS_D }>(); // dr-d
        let a = b.add(&FieldElement::ONE);
        let b = b.sub(&r);
        let c = a.mul(&b);

        // compute N := (r+1)(a-2d)
        let a = r.add(&FieldElement::ONE);
        let n = a.mulw::<{ 1 - 2 * EDWARDS_D }>();

        // e = +-sqrt(1/ND) or +-r0 * sqrt(qnr/ND)
        let a = c.mul(&n);
        let InverseSquareRoot {
            root: b,
            is_square: square,
        } = a.isr();
        let c = FieldElement::cond_sel(&r0, &FieldElement::ONE, square); // r? = square ? 1 : r0
        let e = b.mul(&c);

        // s@a = +-|N.e|
        let a = n.mul(&e);
        let a = a.cond_neg(a.lobit() ^ !square);

        // t@b = -+ cN(r-1)((a-2d)e)^2 - 1
        let c = e.mulw::<{ 1 - 2 * EDWARDS_D }>(); // (a-2d)e
        let b = c.sqr();
        let e = r.sub(&FieldElement::ONE);
        let c = b.mul(&e);
        let b = c.mul(&n);
        let b = b.cond_neg(square);
        let b = b.sub(&FieldElement::ONE);

        // isogenize
        let c = a.sqr(); // s^2
        let a = a.add(&a); // 2s
        let e = c.add(&FieldElement::ONE);
        let t = a.mul(&e); // 2s(1+s^2)
        let x = a.mul(&b); // 2st
        let a = FieldElement::ONE.sub(&c);
        let p = Self {
            x,
            y: e.mul(&a), // (1+s^2)(1-s^2)
            z: a.mul(&b), // (1-s^2)t
            t,
        };

        debug_assert!(bool::from(p.point_valid()));
        p
    }

    /// Returns the point that the 112 bytes map to, uniform over the group for uniform bytes.
    pub fn point_from_hash_uniform(hashed_data: &[u8; 2 * SER_BYTES]) -> Self {
        let (first, second) = hashed_data.split_at(SER_BYTES);
        let (mut ser1, mut ser2) = ([0; SER_BYTES], [0; SER_BYTES]);
        ser1.copy_from_slice(first);
        ser2.copy_from_slice(second);
        let pt = Self::point_from_hash_nonuniform(&ser1);
        let pt2 = Self::point_from_hash_nonuniform(&ser2);
        pt.point_add(&pt2)
    }

    /// Returns bytes that [`Self::point_from_hash_nonuniform`] maps to `self`, or none if
    /// there are none for the choice that `hint` makes.
    pub fn invert_elligator_nonuniform(&self, hint: Hint) -> CtOption<[u8; SER_BYTES]> {
        let p = self;
        let bit = |is_set: bool| Choice::from(u8::from(is_set));
        let (sgn_s, sgn_altx, sgn_r0) = (bit(hint.sgn_s), bit(hint.sgn_altx), bit(hint.sgn_r0));
        let (_, b, c) = p.deisogenize(sgn_s, sgn_altx);

        let is_identity = p.t.eq(&FieldElement::ZERO);
        let b = FieldElement::cond_sel(&b, &FieldElement::ONE, is_identity & sgn_altx);
        let c = FieldElement::cond_sel(&c, &FieldElement::ONE, is_identity & sgn_s & !sgn_altx);

        let a = b.mulw::<{ EDWARDS_D - 1 }>();
        let mut b = a.add(&b);
        let mut a = a.sub(&c);
        b = b.add(&c);
        FieldElement::cond_swap(&mut a, &mut b, sgn_s);
        let c = b.mul_qnr();
        let b = c.mul(&a);
        let InverseSquareRoot {
            root: c,
            is_square: mut succ,
        } = b.isr();
        succ |= b.eq(&FieldElement::ZERO);
        let b = c.mul(&a);

        let b = b.cond_neg(sgn_r0 ^ b.lobit());
        // Eliminate duplicate values for identity ...
        succ &= !(b.eq(&FieldElement::ZERO) & (sgn_r0 | sgn_s));

        CtOption::new(b.serialize(), succ)
    }

    /// Returns the first half of 112 bytes that [`Self::point_from_hash_uniform`] maps to
    /// `self`, given the second half, or none if there is none for the choice of `hint`.
    pub fn invert_elligator_uniform(
        &self,
        second_half: &[u8; SER_BYTES],
        hint: Hint,
    ) -> CtOption<[u8; SER_BYTES]> {
        let pt2 = Self::point_from_hash_nonuniform(second_half);
        let pt2 = self.point_sub(&pt2);
        pt2.invert_elligator_nonuniform(hint)
    }
}

#[cfg(test)]
mod tests;
