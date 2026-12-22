#![cfg_attr(any(cx448_checkct, ctverify_wasmcop), no_std, no_main)]

#[cfg(ctverify_wasmcop)]
extern crate ctverify_macros as checkct_macros;

#[cfg(any(cx448_checkct, ctverify_wasmcop))]
include!("../driver/src/main.rs");

#[cfg(not(any(cx448_checkct, ctverify_wasmcop)))]
fn main() -> std::process::ExitCode {
    eprintln!("Run `cargo ctverify run --dir .` from the workspace root.");
    std::process::ExitCode::FAILURE
}
