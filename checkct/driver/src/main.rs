mod driver;
#[cfg(cx448_checkct)]
mod rng;

#[cfg(ctverify_wasmcop)]
checkct_macros::wasmcop!();

#[cfg(cx448_checkct)]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    panic!()
}

#[cfg(cx448_checkct)]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    __checkct_panic()
}

/// The analysis of a path stops when it reaches this function.
#[cfg(cx448_checkct)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn __checkct_panic() -> ! {
    loop {}
}
