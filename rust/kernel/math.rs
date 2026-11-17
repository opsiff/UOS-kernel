// SPDX-License-Identifier: GPL-2.0

//! C ABI facades for the math helpers in `kernel::algo`.
//!
//! The C files under `lib/math/` cannot call the Rust API directly, so they
//! go through these `extern "C"` symbols. With `CONFIG_RUST=n` the original C
//! implementations in those files are used instead, so a kernel without Rust
//! support still links.
//!
//! The C side owns each ABI and its export; `rust/Makefile` keeps the
//! automatic `rust/exports.c` list limited to the C-exported names.

/// gcd(), C ABI entry point.
///
/// # Safety
///
/// This is a C ABI entry point: the declaration in `include/linux/gcd.h` must
/// keep matching this signature exactly (types, order and width). The arguments
/// are plain integers, so there are no other preconditions.
#[no_mangle]
pub unsafe extern "C" fn gcd_rs(a: usize, b: usize) -> usize {
    crate::algo::gcd::gcd(a, b)
}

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
