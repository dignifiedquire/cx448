#![cfg_attr(cx448_checkct, no_std)]
#![cfg_attr(cx448_checkct, no_main)]

#[cfg(cx448_checkct)]
include!("../driver/src/main.rs");

#[cfg(not(cx448_checkct))]
fn main() -> std::process::ExitCode {
    eprintln!("Run `cargo ctverify run --dir .` from the workspace root.");
    std::process::ExitCode::FAILURE
}
