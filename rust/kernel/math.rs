// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the integer helpers in `kernel::algo`.
//!
//! `lib/math/int_sqrt.c` cannot call the Rust API directly: it goes through
//! this `extern "C"` symbol. With `CONFIG_RUST=n` the original C
//! implementation in that file is used instead, so a kernel without Rust support
//! still links.
//!
//! The C export is plain `EXPORT_SYMBOL()`, i.e. non-GPL, while Rust's
//! automatic export (`rust/exports.c`) is GPL-only, so the `_rs` symbol is
//! excluded from that automatic list (`rust/Makefile`): the only exported name
//! stays the C one, `int_sqrt`.

/// int_sqrt(), C ABI entry point.
///
/// # Safety
///
/// This is a C ABI entry point: the declaration in `include/linux/math.h` must
/// keep matching this signature exactly (types, order and width). The argument
/// is a plain integer, so there are no other preconditions.
#[no_mangle]
pub unsafe extern "C" fn int_sqrt_rs(x: usize) -> usize {
    crate::algo::int_sqrt::int_sqrt(x)
}
