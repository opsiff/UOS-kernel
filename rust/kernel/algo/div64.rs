// SPDX-License-Identifier: GPL-2.0

//! 64/64 and 64/32 division helpers, and a 128-bit multiply-add-divide.
//!
//! Counterparts of the generic implementations in `lib/math/div64.c`:
//! `div64_u64()`, `div64_u64_rem()`, `iter_div_u64_rem()` and
//! `mul_u64_add_u64_div_u64()`. All four are exported with plain
//! `EXPORT_SYMBOL` (non-GPL), so the C file keeps the ABI and forwards to the
//! `extern "C"` facade in `kernel::math` when `CONFIG_RUST` is enabled.
//!
//! # Division semantics
//!
//! `div64_u64()` and `div64_u64_rem()` are the plain 64-bit divide and modulo.
//! The bit-by-bit algorithm C uses on 32-bit targets exists only because those
//! CPUs lack a 64/64 divide; Rust `u64 / u64` and `u64 % u64` produce the same
//! floor division on every target. A zero divisor is undefined behaviour in C
//! and traps in Rust the same way (no explicit check).
//!
//! `iter_div_u64_rem()` subtracts the divisor in a loop. It is meant for
//! dividends that are not much larger than the divisor; a zero divisor loops
//! forever, exactly as the C version does.
//!
//! `mul_u64_add_u64_div_u64()` computes `(a * b + c) / d` with a 128-bit
//! intermediate. It returns `u64::MAX` when the quotient does not fit in `u64`
//! (the C `~0ULL`) and divides by zero when `d == 0`, again matching C.
//!
//! # Scope
//!
//! On x86 `mul_u64_add_u64_div_u64()` is an inline assembly function in
//! `arch/x86/include/asm/div64.h`, so the generic version here only runs on
//! other architectures. `div64_u64()` and `div64_u64_rem()` are `static
//! inline` in `include/linux/math64.h` on 64-bit, so their `div64.c` bodies
//! (and this Rust counterpart) only replace 32-bit builds. `iter_div_u64_rem()`
//! has no architecture override and is replaced everywhere.
//!
//! # Removal path
//!
//! The C file stays as the carrier of the four `EXPORT_SYMBOL`s; Rust only
//! emits `EXPORT_SYMBOL_GPL` (`EXPORT_SYMBOL_RUST_GPL` in `rust/exports.c`),
//! so the exports cannot move. The C bodies can be reclaimed once their last C
//! callers migrate.

#[cfg(CONFIG_64BIT)]
const BITS_PER_ITER: u32 = 32;
#[cfg(not(CONFIG_64BIT))]
const BITS_PER_ITER: u32 = 16;

/// Returns `dividend / divisor`.
///
/// Counterpart of C's `div64_u64()` in `lib/math/div64.c`.
///
/// # Examples
///
/// ```
/// assert_eq!(kernel::algo::div64::div64_u64(100, 7), 14);
/// assert_eq!(kernel::algo::div64::div64_u64(u64::MAX, 2), 9_223_372_036_854_775_807);
/// ```
#[inline]
pub fn div64_u64(dividend: u64, divisor: u64) -> u64 {
    dividend / divisor
}

/// Sets `*remainder` to `dividend % divisor` and returns `dividend / divisor`.
///
/// Counterpart of C's `div64_u64_rem()` in `lib/math/div64.c`.
///
/// # Examples
///
/// ```
/// let mut rem = 0;
/// assert_eq!(kernel::algo::div64::div64_u64_rem(100, 7, &mut rem), 14);
/// assert_eq!(rem, 2);
/// ```
#[inline]
pub fn div64_u64_rem(dividend: u64, divisor: u64, remainder: &mut u64) -> u64 {
    *remainder = dividend % divisor;
    dividend / divisor
}

/// Returns `dividend / divisor` by repeated subtraction, and sets `*remainder`.
///
/// Counterpart of C's `iter_div_u64_rem()` in `lib/math/div64.c`. Use it only
/// when the quotient is expected to be small.
///
/// # Examples
///
/// ```
/// let mut rem = 0;
/// assert_eq!(kernel::algo::div64::iter_div_u64_rem(100, 7, &mut rem), 14);
/// assert_eq!(rem, 2);
/// ```
#[inline]
pub fn iter_div_u64_rem(dividend: u64, divisor: u32, remainder: &mut u64) -> u32 {
    let mut quotient = 0u32;
    let mut n = dividend;

    while n >= divisor as u64 {
        n -= divisor as u64;
        quotient += 1;
    }

    *remainder = n;
    quotient
}

/// Returns `(a * b + c) / d`, the 128-bit intermediate divided by `d`.
///
/// Counterpart of C's `mul_u64_add_u64_div_u64()` in `lib/math/div64.c`. It
/// returns `u64::MAX` when the quotient does not fit in `u64`, and divides by
/// zero when `d == 0`, matching the C behaviour.
///
/// # Examples
///
/// ```
/// assert_eq!(kernel::algo::div64::mul_u64_add_u64_div_u64(10, 20, 0, 3), 66);
/// assert_eq!(kernel::algo::div64::mul_u64_add_u64_div_u64(1, u64::MAX, 1, 1), u64::MAX);
/// ```
pub fn mul_u64_add_u64_div_u64(a: u64, b: u64, c: u64, d: u64) -> u64 {
    let (mut n_lo, mut n_hi) = mul_u64_u64_add_u64(a, b, c);

    if n_hi == 0 {
        return div64_u64(n_lo, d);
    }

    if n_hi >= d {
        if d == 0 {
            // Trigger a runtime divide-by-zero, matching C's `~0UL / zero`.
            return u64::MAX / core::hint::black_box(0u64);
        }
        // Overflow: the quotient does not fit in u64.
        return u64::MAX;
    }

    // Left-align the divisor, shifting the dividend to match.
    let mut d = d;
    let d_z_hi = d.leading_zeros() as u32;
    if d_z_hi != 0 {
        d <<= d_z_hi;
        n_hi = (n_hi << d_z_hi) | (n_lo >> (64 - d_z_hi));
        n_lo <<= d_z_hi;
    }

    let mut reps = 64 / BITS_PER_ITER;
    if (n_hi >> 32) as u32 == 0 {
        reps -= 32 / BITS_PER_ITER;
        n_hi = (n_hi << 32) | (n_lo >> 32);
        n_lo <<= 32;
    }
    #[cfg(not(CONFIG_64BIT))]
    if (n_hi >> 48) as u32 == 0 {
        reps -= 1;
        n_hi = (n_hi << 16) | (n_lo >> 48);
        n_lo <<= 16;
    }

    // Invert the dividend so the loop can add instead of subtract.
    n_lo = !n_lo;
    n_hi = !n_hi;

    // The most significant BITS_PER_ITER bits of the divisor, used to
    // underestimate the quotient digit.
    let d_msig = (d >> (64 - BITS_PER_ITER)) + 1;

    let mut quotient: u64 = 0;
    while reps != 0 {
        reps -= 1;

        let mut q_digit = (!n_hi >> (64 - 2 * BITS_PER_ITER)) / d_msig;
        let mut overflow = (n_hi >> (64 - BITS_PER_ITER)) as u32;

        n_hi = (n_hi << BITS_PER_ITER) | (n_lo >> (64 - BITS_PER_ITER));
        n_lo <<= BITS_PER_ITER;

        let (lo, hi) = mul_u64_u64_add_u64(d, q_digit, n_hi);
        n_hi = lo;
        overflow = overflow.wrapping_add(hi as u32);

        // The guessed digit can be low; correct it with two's-complement
        // subtraction of the divisor.
        while overflow < (0xffff_ffffu32 >> (32 - BITS_PER_ITER)) {
            q_digit += 1;
            n_hi = n_hi.wrapping_add(d);
            overflow = overflow.wrapping_add((n_hi < d) as u32);
        }

        quotient = (quotient << BITS_PER_ITER) + q_digit;
    }

    // The above only bounds the remainder; one more divisor may fit.
    if n_hi.wrapping_add(d) > n_hi {
        quotient += 1;
    }

    quotient
}

/// Computes the 128-bit `a * b + c`, returning `(low, high)` halves.
fn mul_u64_u64_add_u64(a: u64, b: u64, c: u64) -> (u64, u64) {
    let prod = (a as u128).wrapping_mul(b as u128).wrapping_add(c as u128);
    (prod as u64, (prod >> 64) as u64)
}
