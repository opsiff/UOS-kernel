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

use core::ffi::c_void;

use crate::algo::polynomial::{polynomial_calc, PolynomialTerm};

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
