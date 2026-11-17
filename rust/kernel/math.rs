// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the integer helpers in `kernel::algo`.
//!
//! `lib/math/int_pow.c` cannot call the Rust API directly: it goes through
//! this `extern "C"` symbol. With `CONFIG_RUST=n` the original C
//! implementation in that file is used instead, so a kernel without Rust support
//! still links.
//!
//! The C export is `EXPORT_SYMBOL_GPL`, the same license that
//! `rust/exports.c` emits automatically, so the `_rs` symbol is excluded from
//! that automatic list (`rust/Makefile`): the only exported name stays the C
//! one, `int_pow`.

/// int_pow(), C ABI entry point.
///
/// # Safety
///
/// This is a C ABI entry point: the declaration in `include/linux/math.h` must
/// keep matching this signature exactly (types, order and width). The arguments
/// are plain integers, so there are no other preconditions.
#[no_mangle]
pub unsafe extern "C" fn int_pow_rs(base: u64, exp: u32) -> u64 {
    crate::algo::int_pow::int_pow(base, exp)
}
