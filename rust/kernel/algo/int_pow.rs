// SPDX-License-Identifier: GPL-2.0

//! Integer power.
//!
//! Counterpart of C's `int_pow()` in `lib/math/int_pow.c`, declared in
//! `include/linux/math.h`. The C body is a square-and-multiply into a wrapping
//! `u64`, so this is an implementation, not a wrapper.
//!
//! # Overflow
//!
//! C multiplies into `u64` and relies on unsigned wrap-around; its result is
//! exactly `base` raised to `exp` modulo 2^64. [`u64::wrapping_pow`]
//! computes that same value.
//!
//! # Removal path
//!
//! `lib/math/int_pow.c` can be deleted once its last C caller migrates. The
//! export is not a blocker: `int_pow` is `EXPORT_SYMBOL_GPL`, which is
//! exactly what `rust/exports.c` emits for Rust symbols automatically.

/// Returns `base` raised to `exp`, wrapping on overflow.
///
/// Counterpart of C's `int_pow()` in `lib/math/int_pow.c`.
///
/// # Examples
///
/// ```
/// assert_eq!(kernel::algo::int_pow::int_pow(2, 10), 1024);
/// assert_eq!(kernel::algo::int_pow::int_pow(2, 64), 0); // wraps
/// assert_eq!(kernel::algo::int_pow::int_pow(0, 0), 1);
/// ```
#[inline]
pub fn int_pow(base: u64, exp: u32) -> u64 {
    base.wrapping_pow(exp)
}
