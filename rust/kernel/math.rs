// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the integer helpers in `kernel::algo`.
//!
//! `lib/math/polynomial.c` cannot call the Rust API directly: it goes through
//! this `extern "C"` symbol. With `CONFIG_RUST=n` the original C
//! implementation in that file is used instead, so a kernel without Rust
//! support still links.
//!
//! The C export is `EXPORT_SYMBOL_GPL`, the same license that
//! `rust/exports.c` emits automatically, so the `_rs` symbol keeps that
//! automatic export: `CONFIG_POLYNOMIAL` is tristate and `polynomial.ko`,
//! when built as a module, resolves this GPL-only symbol from vmlinux.

use core::ffi::c_void;

use crate::algo::polynomial::{polynomial_calc, PolynomialTerm};

/// Fixed prefix of C's `struct polynomial`, see `include/linux/polynomial.h`.
///
/// `terms[]` is a flexible array member walked manually; only the fixed
/// `total_divider` member is represented here.
#[repr(C)]
struct PolynomialHeader {
    total_divider: i64,
}

/// polynomial_calc(), C ABI entry point.
///
/// # Safety
///
/// `poly` must point to a valid `struct polynomial` whose `terms[]`
/// flexible array is terminated by a term of degree 0, per the contract in
/// `include/linux/polynomial.h`. The term count is discovered by walking to
/// that degree-0 term, so a missing sentinel reads out of bounds exactly as
/// the C loop would. `data` is a plain integer, so it has no preconditions.
#[no_mangle]
pub unsafe extern "C" fn polynomial_calc_rs(poly: *const c_void, data: i64) -> i64 {
    let poly = poly.cast::<PolynomialHeader>();
    let total_divider = unsafe { (*poly).total_divider };
    // `terms[]` follows `total_divider` with no padding (both 8-aligned),
    // so the term array starts right after the header.
    let terms = unsafe { poly.add(1) }.cast::<PolynomialTerm>();

    // The flexible array has no length; walk it to the degree-0 sentinel,
    // matching C's `do { ... } while ((term++)->deg);`.
    let mut len = 0;
    loop {
        let deg = unsafe { (*terms.add(len)).deg };
        len += 1;
        if deg == 0 {
            break;
        }
    }

    let terms = unsafe { core::slice::from_raw_parts(terms, len) };
    polynomial_calc(terms, total_divider, data)
}
