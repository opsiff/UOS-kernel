// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the integer helpers in `kernel::algo`.
//!
//! `lib/math/int_log.c` cannot call the Rust API directly: it goes through
//! these `extern "C"` symbols. With `CONFIG_RUST=n` the original C
//! implementation in that file is used instead, so a kernel without Rust
//! support still links.
//!
//! The C exports are plain `EXPORT_SYMBOL()`, which Rust cannot emit (only
//! `EXPORT_SYMBOL_GPL`), so the `_rs` symbols are excluded from the
//! automatic export list (`rust/Makefile`): the only exported names stay the
//! C ones, `intlog2` and `intlog10`.

/// intlog2(), C ABI entry point.
///
/// # Safety
///
/// This is a C ABI entry point: the declaration in `include/linux/int_log.h`
/// must keep matching this signature exactly (types, order and width). The
/// argument is a plain integer, so there are no other preconditions; `value == 0`
/// is handled here exactly as C does (warn and return 0).
#[no_mangle]
pub unsafe extern "C" fn intlog2_rs(value: u32) -> u32 {
    if value == 0 {
        crate::warn_on!(true);
        return 0;
    }

    crate::algo::int_log::intlog2(value)
}

/// intlog10(), C ABI entry point.
///
/// # Safety
///
/// This is a C ABI entry point: the declaration in `include/linux/int_log.h`
/// must keep matching this signature exactly (types, order and width). The
/// argument is a plain integer, so there are no other preconditions; `value == 0`
/// is handled here exactly as C does (warn and return 0).
#[no_mangle]
pub unsafe extern "C" fn intlog10_rs(value: u32) -> u32 {
    if value == 0 {
        crate::warn_on!(true);
        return 0;
    }

    crate::algo::int_log::intlog10(value)
}
