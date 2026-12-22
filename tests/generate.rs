//! Key generation from a generator that fails.

#![cfg(feature = "rand_core")]

use core::fmt;

use chacha20::rand_core::{TryCryptoRng, TryRng};
use cx448::{
    Generate, SigningKey,
    x448::{EphemeralSecret, StaticSecret},
};

struct FailingRng;

impl TryRng for FailingRng {
    type Error = fmt::Error;

    fn try_next_u32(&mut self) -> Result<u32, fmt::Error> {
        Err(fmt::Error)
    }

    fn try_next_u64(&mut self) -> Result<u64, fmt::Error> {
        Err(fmt::Error)
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), fmt::Error> {
        Err(fmt::Error)
    }
}

impl TryCryptoRng for FailingRng {}

#[test]
fn a_failing_generator_yields_no_signing_key() {
    assert!(SigningKey::try_generate_from_rng(&mut FailingRng).is_err());
}

#[test]
fn a_failing_generator_yields_no_static_secret() {
    assert!(StaticSecret::try_generate_from_rng(&mut FailingRng).is_err());
}

#[test]
fn a_failing_generator_yields_no_ephemeral_secret() {
    assert!(EphemeralSecret::try_generate_from_rng(&mut FailingRng).is_err());
}
