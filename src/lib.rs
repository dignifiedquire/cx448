#![no_std]
#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the public interface is not written yet")
)]
mod eddsa;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the public interface is not written yet")
)]
mod elligator;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the public interface is not written yet")
)]
mod field;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the public interface is not written yet")
)]
mod point;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the public interface is not written yet")
)]
mod scalar;
