// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the division helpers in `kernel::algo`.
//!
//! `lib/math/div64.c` cannot call the Rust API directly: it goes through these
//! `extern "C"` symbols. With `CONFIG_RUST=n` the original C implementations in
//! that file are used instead, so a kernel without Rust support still links and
//! still exports the four symbols.
//!
//! The C exports are plain `EXPORT_SYMBOL` (non-GPL), while `rust/exports.c`
//! only emits `EXPORT_SYMBOL_GPL`, so the `_rs` symbols are excluded from the
//! automatic list (`rust/Makefile`): the only exported names stay the C ones.

/// div64_u64(), C ABI entry point.
///
/// # Safety
///
/// The declaration in `include/linux/math64.h` must keep matching this
/// signature exactly (types, order and width). The arguments are plain
/// integers, so there are no other preconditions.
#[no_mangle]
pub unsafe extern "C" fn div64_u64_rs(dividend: u64, divisor: u64) -> u64 {
    crate::algo::div64::div64_u64(dividend, divisor)
}

/// div64_u64_rem(), C ABI entry point.
///
/// # Safety
///
/// The declaration in `include/linux/math64.h` must keep matching this
/// signature exactly (types, order and width). `remainder` must be a valid,
/// writable pointer to a `u64`, matching the C contract for the out parameter.
#[no_mangle]
pub unsafe extern "C" fn div64_u64_rem_rs(dividend: u64, divisor: u64, remainder: *mut u64) -> u64 {
    // SAFETY: the C caller passes a valid, writable `u64 *`, as required above.
    crate::algo::div64::div64_u64_rem(dividend, divisor, unsafe { &mut *remainder })
}

/// iter_div_u64_rem(), C ABI entry point.
///
/// # Safety
///
/// The declaration in `include/linux/math64.h` must keep matching this
/// signature exactly (types, order and width). `remainder` must be a valid,
/// writable pointer to a `u64`, matching the C contract for the out parameter.
#[no_mangle]
pub unsafe extern "C" fn iter_div_u64_rem_rs(
    dividend: u64,
    divisor: u32,
    remainder: *mut u64,
) -> u32 {
    // SAFETY: the C caller passes a valid, writable `u64 *`, as required above.
    crate::algo::div64::iter_div_u64_rem(dividend, divisor, unsafe { &mut *remainder })
}

/// mul_u64_add_u64_div_u64(), C ABI entry point.
///
/// # Safety
///
/// The declaration in `include/linux/math64.h` must keep matching this
/// signature exactly (types, order and width). The arguments are plain
/// integers, so there are no other preconditions.
#[no_mangle]
pub unsafe extern "C" fn mul_u64_add_u64_div_u64_rs(a: u64, b: u64, c: u64, d: u64) -> u64 {
    crate::algo::div64::mul_u64_add_u64_div_u64(a, b, c, d)
}
