// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the math helpers in `kernel::algo`.
//!
//! `lib/math/lcm.c` cannot call the Rust API directly: it goes through these
//! `extern "C"` symbols. With `CONFIG_RUST=n` the original C implementation
//! in that file is used instead, so a kernel without Rust support still links.
//!
//! The C exports are `EXPORT_SYMBOL_GPL`, the same license that
//! `rust/exports.c` emits automatically, so the `_rs` symbols are excluded
//! from that automatic list (`rust/Makefile`): the only exported names stay
//! the C ones, `lcm` and `lcm_not_zero`.

/// lcm(), C ABI entry point.
///
/// # Safety
///
/// This is a C ABI entry point: the declaration in `include/linux/lcm.h` must
/// keep matching this signature exactly (types, order and width). The arguments
/// are plain integers, so there are no other preconditions.
#[no_mangle]
pub unsafe extern "C" fn lcm_rs(a: usize, b: usize) -> usize {
    crate::algo::lcm::lcm(a, b)
}

/// lcm_not_zero(), C ABI entry point.
///
/// # Safety
///
/// This is a C ABI entry point: the declaration in `include/linux/lcm.h` must
/// keep matching this signature exactly (types, order and width). The arguments
/// are plain integers, so there are no other preconditions.
#[no_mangle]
pub unsafe extern "C" fn lcm_not_zero_rs(a: usize, b: usize) -> usize {
    crate::algo::lcm::lcm_not_zero(a, b)
}
