//! The reader of a fuzz input, with selector bytes for the edge values of Curve448.

use crate::edwards;

/// The bytes of a field element, a scalar or a Decaf448 point.
type Bytes = [u8; 56];

/// The field modulus `p = 2^448 - 2^224 - 1`, in little-endian order.
pub const P: Bytes = {
    let mut p = [0xff; 56];
    p[28] = 0xfe;
    p
};

/// The group order `l`, in little-endian order.
pub const L: Bytes = [
    0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23, 0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2, 0x6c, 0x21,
    0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4, 0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
];

/// The unread rest of a fuzz input. Past its end it reads zeros.
#[derive(Debug)]
pub struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn byte(&mut self) -> u8 {
        let [byte] = self.bytes();
        byte
    }

    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        let taken = self.take(N);
        out[..taken.len()].copy_from_slice(taken);
        out
    }

    /// Returns the next `len` bytes, or fewer at the end of the input.
    pub fn take(&mut self, len: usize) -> &'a [u8] {
        let (taken, rest) = self.0.split_at(len.min(self.0.len()));
        self.0 = rest;
        taken
    }

    /// Returns all bytes left.
    pub fn rest(&mut self) -> &'a [u8] {
        self.take(self.0.len())
    }

    /// Returns 56 bytes for a field element: any bytes, or a value at most 128 away from zero,
    /// `p`, `2^448`, `(p - 1) / 2`, `2^224` or a limb boundary.
    pub fn field_bytes(&mut self) -> Bytes {
        let edge = match self.byte() % 24 {
            0..12 => return self.bytes(),
            12 => [0; 56],
            13 => P,
            14 => [0xff; 56],
            15 => halve(&P),
            16 => power_of_two(224),
            limb => power_of_two(56 * (usize::from(limb) - 16)),
        };
        offset(&edge, self.byte().cast_signed())
    }

    /// Returns 56 bytes for a scalar: any bytes, or a value at most 128 away from a multiple
    /// of `l`, `2^448`, `2^446`, `(l - 1) / 2` or a limb boundary.
    pub fn scalar_bytes(&mut self) -> Bytes {
        let edge = match self.byte() % 24 {
            0..10 => return self.bytes(),
            multiple @ 10..15 => (10..multiple).fold([0; 56], |sum, _| add(&sum, &L)),
            15 => [0xff; 56],
            16 => power_of_two(446),
            17 => halve(&L),
            limb => power_of_two(64 * (usize::from(limb) - 17)),
        };
        offset(&edge, self.byte().cast_signed())
    }

    /// Returns 57 bytes for an Ed448 point: any bytes, a point of low order, a field edge with
    /// any last byte, or a multiple of the generator. The last three can have a point of low
    /// order added, the sign of `x` flipped and unused bits of the last byte set.
    pub fn eddsa_bytes(&mut self) -> [u8; 57] {
        let mut enc = [0; 57];
        match self.byte() % 4 {
            0 => return self.bytes(),
            1 => enc = edwards::LOW_ORDER[usize::from(self.byte() % 4)],
            2 => {
                enc[..56].copy_from_slice(&self.field_bytes());
                enc[56] = self.byte();
            }
            _ => enc = edwards::multiple_of_generator(&self.scalar_bytes()),
        }
        let change = self.byte();
        if let Some(sum) = edwards::add_low_order(&enc, change & 3) {
            enc = sum;
        }
        enc[56] ^= change & 0x80;
        if change & 0x40 != 0 {
            enc[56] |= 1 << (change >> 3 & 7);
        }
        enc
    }
}

fn power_of_two(exponent: usize) -> Bytes {
    let mut out = [0; 56];
    out[exponent / 8] = 1 << (exponent % 8);
    out
}

fn halve(value: &Bytes) -> Bytes {
    let mut out = [0; 56];
    let mut carry = 0;
    for (out, byte) in out.iter_mut().zip(value).rev() {
        *out = byte >> 1 | carry << 7;
        carry = byte & 1;
    }
    out
}

/// Returns `a + b` modulo `2^448`.
pub fn add(a: &Bytes, b: &Bytes) -> Bytes {
    let mut out = [0; 56];
    let mut carry = 0;
    for ((out, a), b) in out.iter_mut().zip(a).zip(b) {
        let sum = u16::from(*a) + u16::from(*b) + carry;
        *out = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    out
}

/// Returns `value + delta` modulo `2^448`.
fn offset(value: &Bytes, delta: i8) -> Bytes {
    let mut addend = [if delta < 0 { 0xff } else { 0 }; 56];
    addend[0] = delta.cast_unsigned();
    add(value, &addend)
}
