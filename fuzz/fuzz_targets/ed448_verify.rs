//! Ed448 verification of any key, signature, message, context and mode.
//!
//! Half of the inputs are signatures made here and then changed, since random bytes never
//! verify.
#![no_main]

use cx448::{
    Signature, VerifyingKey,
    hazmat::{
        eddsa::{
            self, Mode, decaf_ed448_prehash_init, decaf_ed448_verify, decaf_ed448_verify_prehash,
        },
        point::EddsaPoint,
        scalar::Scalar,
    },
    shake::{
        Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    },
};
use cx448_fuzz::{
    edwards,
    input::{self, Input},
    libdecaf,
};
use libfuzzer_sys::fuzz_target;

/// What a verifier takes.
#[derive(Debug)]
struct Case {
    pubkey: [u8; 57],
    signature: [u8; 114],
    is_prehashed: bool,
    context: Vec<u8>,
    message: Vec<u8>,
}

impl Case {
    fn read(input: &mut Input<'_>) -> Self {
        let pubkey = input.eddsa_bytes();
        let mut signature = [0; 114];
        signature[..57].copy_from_slice(&input.eddsa_bytes());
        signature[57..113].copy_from_slice(&input.scalar_bytes());
        signature[113] = input.byte() & input.byte();
        let is_prehashed = input.byte() & 1 == 1;
        let context_len = usize::from(input.byte());
        Self {
            pubkey,
            signature,
            is_prehashed,
            context: input.take(context_len).to_vec(),
            message: input.rest().to_vec(),
        }
    }

    /// Returns a valid signature and the changes still to apply. It is invalid if a scalar is
    /// a multiple of the group order or the input flips the sign of a point.
    fn read_and_sign<'a>(input: &mut Input<'a>) -> (Self, &'a [u8]) {
        let secret = input.scalar_bytes();
        let nonce = input.scalar_bytes();
        let [pubkey_change, r_change, flags, context_len, message_len] = input.bytes();
        let is_prehashed = flags & 1 == 1;
        let context = input.take(usize::from(context_len)).to_vec();
        let message = input.take(usize::from(message_len)).to_vec();

        let change = |enc: [u8; 57], change: u8| {
            let mut enc = edwards::add_low_order(&enc, change & 3).unwrap_or(enc);
            enc[56] ^= change & 0x80;
            enc
        };
        let pubkey = change(edwards::multiple_of_generator(&secret), pubkey_change);
        let r = change(edwards::multiple_of_generator(&nonce), r_change);

        // RFC 8032, section 5.2.6, with the secret scalar and the nonce taken as given.
        let mut hash = Shake256::default();
        hash.update(b"SigEd448");
        hash.update(&[u8::from(is_prehashed), context.len().to_le_bytes()[0]]);
        hash.update(&context);
        hash.update(&r);
        hash.update(&pubkey);
        hash.update(&message);
        let mut challenge = [0; 114];
        hash.finalize_xof().read(&mut challenge);
        let response = Scalar::decode_long(&challenge)
            .mul(&Scalar::decode_long(&secret))
            .add(&Scalar::decode_long(&nonce));

        let mut signature = [0; 114];
        signature[..57].copy_from_slice(&r);
        signature[57..113].copy_from_slice(&response.encode());
        let case = Self {
            pubkey,
            signature,
            is_prehashed,
            context,
            message,
        };
        let is_changed = (pubkey_change | r_change) & 0x80 != 0;
        let is_low_order = edwards::LOW_ORDER.contains(&case.pubkey)
            || edwards::LOW_ORDER
                .iter()
                .any(|point| point[..] == case.signature[..57]);
        if !is_changed && !is_low_order {
            assert!(
                case.verify(),
                "a signature made from the scalars {secret:02x?} and {nonce:02x?} is rejected"
            );
        }
        (case, input.rest())
    }

    /// Applies the changes that `input` lists, each a kind, a position and a value.
    fn change(&mut self, input: &mut Input<'_>) {
        while !input.is_empty() {
            let [kind, low, high, value] = input.bytes();
            let position = usize::from(u16::from_le_bytes([low, high]));
            let flip = |bytes: &mut [u8]| {
                if !bytes.is_empty() {
                    bytes[position / 8 % bytes.len()] ^= 1 << (position % 8);
                }
            };
            match kind % 8 {
                0 => flip(&mut self.signature),
                1 => flip(&mut self.pubkey),
                2 => flip(&mut self.context),
                3 => flip(&mut self.message),
                4 => self.is_prehashed ^= true,
                5 => {
                    // The last byte of each half of the signature and of the key holds the
                    // bits that a decoder must find clear.
                    let last = match position % 3 {
                        0 => &mut self.pubkey[56],
                        1 => &mut self.signature[56],
                        _ => &mut self.signature[113],
                    };
                    *last ^= 1 << (value % 8);
                }
                6 => {
                    // The sum of S and a multiple of the group order wraps at 2^448.
                    let mut response = [0; 56];
                    response.copy_from_slice(&self.signature[57..113]);
                    for _ in 0..=value % 4 {
                        response = input::add(&response, &input::L);
                    }
                    self.signature[57..113].copy_from_slice(&response);
                }
                _ => {
                    let response = Scalar::decode_long(&self.signature[57..113]);
                    let negated = Scalar::ZERO.sub(&response);
                    self.signature[57..113].copy_from_slice(&negated.encode());
                }
            }
        }
    }

    /// Returns the decision of both libraries, and panics if any two functions disagree.
    fn verify(&self) -> bool {
        let mode = if self.is_prehashed {
            Mode::Ed448ph
        } else {
            Mode::Ed448
        };
        let pubkey = EddsaPoint(self.pubkey);
        let signature = eddsa::Signature::from_bytes(&self.signature);
        let is_valid = libdecaf::ed448_verify(
            &self.signature,
            &self.pubkey,
            &self.message,
            self.is_prehashed,
            &self.context,
        );
        let rust = decaf_ed448_verify(&signature, &pubkey, &self.message, mode, &self.context);
        self.same("decaf_ed448_verify", rust.is_ok(), is_valid);

        let is_valid_prehash = libdecaf::ed448_verify_prehash(
            &self.signature,
            &self.pubkey,
            &self.message,
            &self.context,
        );
        let mut hash = decaf_ed448_prehash_init();
        hash.update(&self.message);
        let rust = decaf_ed448_verify_prehash(&signature, &pubkey, &hash, &self.context);
        self.same("decaf_ed448_verify_prehash", rust.is_ok(), is_valid_prehash);

        // libdecaf has no key type. A decoded key must give the same decisions, except that
        // the key type refuses the points of low order that libdecaf decodes.
        let key = VerifyingKey::from_bytes(&self.pubkey);
        let (_, is_key_valid) =
            libdecaf::Point::point_decode_like_eddsa_and_mul_by_ratio(&self.pubkey);
        let is_low_order = edwards::LOW_ORDER.contains(&self.pubkey);
        self.same(
            "VerifyingKey::from_bytes",
            key.is_ok(),
            is_key_valid && !is_low_order,
        );
        if let Ok(key) = key {
            let signature = Signature::from_bytes(&self.signature);
            let rust = key.verify_prehashed(&self.context, &hash, &signature);
            self.same(
                "VerifyingKey::verify_prehashed",
                rust.is_ok(),
                is_valid_prehash,
            );
            let rust = match (self.is_prehashed, <&[u8; 64]>::try_from(&self.message[..])) {
                (false, _) => key.verify_ctx(&self.context, &self.message, &signature),
                (true, Ok(prehashed)) => {
                    key.verify_prehashed_bytes(&self.context, prehashed, &signature)
                }
                (true, Err(_)) => return is_valid,
            };
            self.same("VerifyingKey::verify_ctx", rust.is_ok(), is_valid);
        }
        is_valid
    }

    fn same(&self, operation: &str, rust: bool, c: bool) {
        assert_eq!(rust, c, "{operation} of {self:02x?}");
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    if input.byte() & 1 == 0 {
        Case::read(&mut input).verify();
    } else {
        let (mut case, changes) = Case::read_and_sign(&mut input);
        if !changes.is_empty() {
            case.change(&mut Input::new(changes));
            case.verify();
        }
    }
});
