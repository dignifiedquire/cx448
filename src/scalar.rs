//! Scalars modulo the order of the prime-order subgroup,
//! `q = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885`.
//!
//! The functions follow `per_curve/scalar.tmpl.c` of libdecaf (Copyright (c) 2015-2016
//! Cryptography Research, Inc., MIT License), and keep their names.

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
    reason = "the word arithmetic keeps the low word of a chain, and the width of a word depends on the target"
)]

pub(crate) mod lattice;

use core::array;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

cpubits::cpubits! {
    16 | 32 => {
        /// A limb.
        pub type Word = u32;

        /// Twice the width of a limb.
        type DoubleWord = u64;

        /// Twice the width of a limb, signed.
        type SignedDoubleWord = i64;
    }
    64 => {
        /// A limb.
        pub type Word = u64;

        /// Twice the width of a limb.
        type DoubleWord = u128;

        /// Twice the width of a limb, signed.
        type SignedDoubleWord = i128;
    }
}

/// The bits of a limb.
const WBITS: u32 = Word::BITS;

/// The bits of the group order `l`, `scalar_bits` of libdecaf's `curve_data.py`.
pub(crate) const SCALAR_BITS: usize = 446;

/// The limbs of a scalar.
pub(crate) const SCALAR_LIMBS: usize = SCALAR_BITS.div_ceil(WBITS as usize);

/// The bytes of an encoded scalar.
pub(crate) const SCALAR_SER_BYTES: usize = SCALAR_BITS.div_ceil(8);

/// `-1 / l` modulo the limb, as in `scalar.tmpl.c` of libdecaf.
const MONTGOMERY_FACTOR: Word = 0x03bd_440f_ae91_8bc5_u64 as Word;

/// The group order `l` of RFC 8032, section 5.2.
const SC_P: Scalar = Scalar::literal([
    0x2378_c292_ab58_44f3,
    0x216c_c272_8dc5_8f55,
    0xc44e_db49_aed6_3690,
    0xffff_ffff_7cca_23e9,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x3fff_ffff_ffff_ffff,
]);

/// `2^896` modulo the group order, as in `scalar.tmpl.c` of libdecaf.
const SC_R2: Scalar = Scalar::literal([
    0xe353_9257_049b_9b60,
    0x7af3_2c4b_c1b1_95d9,
    0x0d66_de23_88ea_1859,
    0xae17_cf72_5ee4_d838,
    0x1a9c_c14b_a3c4_7c44,
    0x2052_bcb7_e4d0_70af,
    0x3402_a939_f823_b729,
]);

/// An integer modulo the group order, below it.
#[derive(Clone, Copy, Debug)]
pub struct Scalar([Word; SCALAR_LIMBS]);

/// A scalar prepared for a signed window or comb: `(scalar + adjustment) / 2`.
///
/// Its digits are read as signed, so a multiplication must never read a plain [`Scalar`].
#[derive(Clone, Copy, Debug)]
pub struct RecodedScalar(Scalar);

impl RecodedScalar {
    /// Returns the limbs, in little-endian order.
    pub fn limbs(&self) -> &[Word; SCALAR_LIMBS] {
        &self.0.0
    }
}

impl Scalar {
    /// The multiplicative identity.
    pub const ONE: Self = Self::literal([1, 0, 0, 0, 0, 0, 0]);

    /// The additive identity.
    pub const ZERO: Self = Self([0; SCALAR_LIMBS]);

    /// Returns the scalar with the given limbs of 64 bits, in little-endian order.
    pub const fn literal(limbs: [u64; 7]) -> Self {
        let mut out = [0; SCALAR_LIMBS];
        let per_limb = SCALAR_LIMBS / 7;
        let mut i = 0;
        while i < SCALAR_LIMBS {
            out[i] = (limbs[i / per_limb] >> (WBITS as usize * (i % per_limb))) as Word;
            i += 1;
        }
        Self(out)
    }

    /// Returns `{extra, accum} - sub`, plus `p` if that is negative, for `extra` of at most one.
    fn sc_subx(accum: &[Word; SCALAR_LIMBS], sub: &Self, p: &Self, extra: Word) -> Self {
        let mut out = [0; SCALAR_LIMBS];
        let mut chain: SignedDoubleWord = 0;
        for i in 0..SCALAR_LIMBS {
            chain = (chain + SignedDoubleWord::from(accum[i])) - SignedDoubleWord::from(sub.0[i]);
            out[i] = chain as Word;
            chain >>= WBITS;
        }
        // 0 or -1
        let borrow = (chain as Word).wrapping_add(extra);

        let mut chain: DoubleWord = 0;
        for i in 0..SCALAR_LIMBS {
            chain = (chain + DoubleWord::from(out[i])) + DoubleWord::from(p.0[i] & borrow);
            out[i] = chain as Word;
            chain >>= WBITS;
        }
        Self(out)
    }

    /// Returns `a * b / 2^448`.
    fn sc_montmul(a: &Self, b: &Self) -> Self {
        let mut accum = [0; SCALAR_LIMBS + 1];
        let mut hi_carry: Word = 0;

        for i in 0..SCALAR_LIMBS {
            let mand = a.0[i];
            let mier = &b.0;

            let mut chain: DoubleWord = 0;
            for j in 0..SCALAR_LIMBS {
                chain +=
                    DoubleWord::from(mand) * DoubleWord::from(mier[j]) + DoubleWord::from(accum[j]);
                accum[j] = chain as Word;
                chain >>= WBITS;
            }
            accum[SCALAR_LIMBS] = chain as Word;

            let mand = accum[0].wrapping_mul(MONTGOMERY_FACTOR);
            let mut chain: DoubleWord = 0;
            let mier = &SC_P.0;
            for j in 0..SCALAR_LIMBS {
                chain +=
                    DoubleWord::from(mand) * DoubleWord::from(mier[j]) + DoubleWord::from(accum[j]);
                if j > 0 {
                    accum[j - 1] = chain as Word;
                }
                chain >>= WBITS;
            }
            chain += DoubleWord::from(accum[SCALAR_LIMBS]);
            chain += DoubleWord::from(hi_carry);
            accum[SCALAR_LIMBS - 1] = chain as Word;
            hi_carry = (chain >> WBITS) as Word;
        }

        let low: [Word; SCALAR_LIMBS] = array::from_fn(|i| accum[i]);
        Self::sc_subx(&low, &SC_P, &SC_P, hi_carry)
    }

    /// Returns `self * b`.
    pub fn mul(&self, b: &Self) -> Self {
        let out = Self::sc_montmul(self, b);
        Self::sc_montmul(&out, &SC_R2)
    }

    /// Returns `a * a / 2^448`.
    fn sc_montsqr(a: &Self) -> Self {
        Self::sc_montmul(a, a)
    }

    /// Returns the limbs, in little-endian order.
    pub fn limbs(&self) -> &[Word; SCALAR_LIMBS] {
        &self.0
    }

    /// Returns `(self + adjustment) / 2`, whose signed digits a multiplication reads.
    pub fn recode(&self, adjustment: &Self) -> RecodedScalar {
        RecodedScalar(self.add(adjustment).halve())
    }

    /// Returns `1 / self`, or none for zero.
    pub fn invert(&self) -> CtOption<Self> {
        // Fermat's little theorem, sliding window.
        // Sliding window is fine here because the modulus isn't secret.
        const SCALAR_WINDOW_BITS: u32 = 3;
        const LAST: usize = (1 << SCALAR_WINDOW_BITS) - 1;
        let mut precmp = [Self::ZERO; 1 << SCALAR_WINDOW_BITS];

        // Precompute precmp = [a^1, a^3, ...]
        precmp[0] = Self::sc_montmul(self, &SC_R2);
        precmp[LAST] = Self::sc_montmul(&precmp[0], &precmp[0]);
        for i in 1..=LAST {
            precmp[i] = Self::sc_montmul(&precmp[i - 1], &precmp[LAST]);
        }

        // Sliding window
        let mut out = Self::ZERO;
        let (mut residue, mut trailing, mut started) = (0u32, 0u32, false);
        for i in (-(SCALAR_WINDOW_BITS as i32)..SCALAR_BITS as i32).rev() {
            if started {
                out = Self::sc_montsqr(&out);
            }

            let mut w = if i >= 0 {
                SC_P.0[i as usize / WBITS as usize]
            } else {
                0
            };
            if i >= 0 && i < WBITS as i32 {
                debug_assert!(w >= 2);
                w -= 2;
            }

            let ii = i as u32 & (WBITS - 1);
            residue = (residue << 1) | ((w >> ii) & 1) as u32;

            if residue >> SCALAR_WINDOW_BITS != 0 {
                debug_assert!(trailing == 0);
                trailing = residue;
                residue = 0;
            }

            if trailing > 0 && (trailing & ((1 << SCALAR_WINDOW_BITS) - 1)) == 0 {
                let odd = precmp[(trailing >> (SCALAR_WINDOW_BITS + 1)) as usize];
                if started {
                    out = Self::sc_montmul(&out, &odd);
                } else {
                    out = odd;
                    started = true;
                }
                trailing = 0;
            }
            trailing <<= 1;
        }
        debug_assert!(residue == 0);
        debug_assert!(trailing == 0);

        // Demontgomerize
        let out = Self::sc_montmul(&out, &Self::ONE);
        crate::point::decaf_bzero!(precmp);
        CtOption::new(out, !out.eq(&Self::ZERO))
    }

    /// Returns `self - b`.
    pub fn sub(&self, b: &Self) -> Self {
        Self::sc_subx(&self.0, b, &SC_P, 0)
    }

    /// Returns `self + b`.
    pub fn add(&self, b: &Self) -> Self {
        let mut out = [0; SCALAR_LIMBS];
        let mut chain: DoubleWord = 0;
        for i in 0..SCALAR_LIMBS {
            chain = (chain + DoubleWord::from(self.0[i])) + DoubleWord::from(b.0[i]);
            out[i] = chain as Word;
            chain >>= WBITS;
        }
        Self::sc_subx(&out, &SC_P, &SC_P, chain as Word)
    }

    /// Returns the scalar `w`.
    pub fn set_unsigned(w: u64) -> Self {
        let mut w = w;
        let mut out = Self::ZERO;
        for limb in out.0.iter_mut().take(size_of::<u64>() / size_of::<Word>()) {
            *limb = w as Word;
            w = w.checked_shr(WBITS).unwrap_or(0);
        }
        out
    }

    /// Returns whether `self` equals `b`.
    pub fn eq(&self, b: &Self) -> Choice {
        let mut diff: Word = 0;
        for i in 0..SCALAR_LIMBS {
            diff |= self.0[i] ^ b.0[i];
        }
        diff.ct_eq(&0)
    }

    /// Returns the limbs of at most [`SCALAR_SER_BYTES`] little-endian bytes, without reducing.
    fn scalar_decode_short(ser: &[u8]) -> Self {
        let mut s = Self::ZERO;
        for (limb, chunk) in s.0.iter_mut().zip(ser.chunks(size_of::<Word>())) {
            for (j, byte) in chunk.iter().enumerate() {
                *limb |= Word::from(*byte) << (8 * j);
            }
        }
        s
    }

    /// Returns `s` reduced, and whether it was below the group order.
    fn reduce_and_check_range(s: &Self) -> (Self, Choice) {
        let mut accum: SignedDoubleWord = 0;
        for i in 0..SCALAR_LIMBS {
            accum = (accum + SignedDoubleWord::from(s.0[i]) - SignedDoubleWord::from(SC_P.0[i]))
                >> WBITS;
        }
        // Here accum == 0 or -1

        // ham-handed reduce
        let s = s.mul(&Self::ONE);

        (s, !(accum as Word).ct_eq(&0))
    }

    /// Returns the scalar with the given little-endian bytes, or none if they are not below
    /// the group order.
    pub fn decode(ser: &[u8; SCALAR_SER_BYTES]) -> CtOption<Self> {
        let (s, is_canonical) = Self::reduce_and_check_range(&Self::scalar_decode_short(ser));
        CtOption::new(s, is_canonical)
    }

    /// Returns the scalar with the given little-endian bytes, reduced.
    pub fn decode_reduce(ser: &[u8; SCALAR_SER_BYTES]) -> Self {
        let (s, _) = Self::reduce_and_check_range(&Self::scalar_decode_short(ser));
        s
    }

    /// Returns the scalar with the given little-endian bytes of any length, reduced.
    pub fn decode_long(ser: &[u8]) -> Self {
        let mut chunks = ser.chunks(SCALAR_SER_BYTES).rev();
        let Some(top) = chunks.next() else {
            return Self::ZERO;
        };

        let mut t1 = Self::scalar_decode_short(top);

        if ser.len() == size_of::<Self>() {
            // ham-handed reduce
            return t1.mul(&Self::ONE);
        }

        for chunk in chunks {
            t1 = Self::sc_montmul(&t1, &SC_R2);
            let (mut t2, _) = Self::reduce_and_check_range(&Self::scalar_decode_short(chunk));
            t1 = t1.add(&t2);
            crate::point::decaf_bzero!(t2);
        }
        t1
    }

    /// Returns the little-endian bytes of `self`.
    pub fn encode(&self) -> [u8; SCALAR_SER_BYTES] {
        let mut ser = [0; SCALAR_SER_BYTES];
        let (chunks, _) = ser.as_chunks_mut::<{ size_of::<Word>() }>();
        for (chunk, limb) in chunks.iter_mut().zip(self.0) {
            *chunk = limb.to_le_bytes();
        }
        ser
    }

    /// Returns `b` if `pick_b` is set, and `a` otherwise.
    pub fn cond_sel(a: &Self, b: &Self, pick_b: Choice) -> Self {
        Self(array::from_fn(|i| {
            Word::conditional_select(&a.0[i], &b.0[i], pick_b)
        }))
    }

    /// Returns `self / 2`.
    pub fn halve(&self) -> Self {
        // The compiler turns the plain mask `-(a & 1)` into a branch on the low bit, and does
        // the same with `core::hint::select_unpredictable`. cargo-checkct found both.
        let is_odd = Choice::from((self.0[0] & 1) as u8);
        let mask = Word::conditional_select(&0, &Word::MAX, is_odd);
        let mut out = [0; SCALAR_LIMBS];
        let mut chain: DoubleWord = 0;
        for i in 0..SCALAR_LIMBS {
            chain = (chain + DoubleWord::from(self.0[i])) + DoubleWord::from(SC_P.0[i] & mask);
            out[i] = chain as Word;
            chain >>= WBITS;
        }
        for i in 0..SCALAR_LIMBS - 1 {
            out[i] = out[i] >> 1 | out[i + 1] << (WBITS - 1);
        }
        out[SCALAR_LIMBS - 1] = out[SCALAR_LIMBS - 1] >> 1 | (chain << (WBITS - 1)) as Word;
        Self(out)
    }
}

impl Default for Scalar {
    fn default() -> Self {
        Self::ZERO
    }
}

impl ConditionallySelectable for Scalar {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self::cond_sel(a, b, choice)
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for RecodedScalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for Scalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests;
