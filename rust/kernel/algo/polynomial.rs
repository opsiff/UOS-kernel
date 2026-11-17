// SPDX-License-Identifier: GPL-2.0

//! Integer polynomial evaluation.
//!
//! Counterpart of C's `polynomial_calc()` in `lib/math/polynomial.c`, declared
//! in `include/linux/polynomial.h`.
//!
//! # API shape
//!
//! C takes `const struct polynomial *poly`, whose `terms[]` is a flexible
//! array member terminated by a term of degree 0. A Rust `&[PolynomialTerm]`
//! slice plus an explicit `total_divider` carries the same information without
//! an `unsafe` incomplete-array access. The field types mirror C's
//! `struct polynomial_term`: `unsigned int deg` -> `u32`, `long` -> `i64`.
//!
//! `PolynomialTerm` is `#[repr(C)]` so the C-ABI facade in [`crate::math`]
//! can view the C `terms[]` array in place as a `&[PolynomialTerm]` without
//! copying each term.
//!
//! # Width
//!
//! C's `long` is 64-bit where Rust runs here, so `i64` is exact. On a 32-bit
//! target `long` would be `i32`; that width is out of scope, like
//! `int_sqrt64()` in [`super::int_sqrt`].
//!
//! # Overflow
//!
//! C multiplies and adds signed `long` values whose overflow is undefined
//! behaviour; the "factor redistribution" comment in `lib/math/polynomial.c`
//! only bounds it for the intended polynomials. The `wrapping_*` operations
//! here make the de-facto two's-complement wrap explicit and deterministic.
//!
//! # Removal path
//!
//! `lib/math/polynomial.c` can be reclaimed once its last C caller migrates.
//! `polynomial_calc` is `EXPORT_SYMBOL_GPL` there, which matches what
//! `rust/exports.c` emits for Rust symbols.

/// One term of a polynomial, mirroring C's `struct polynomial_term`.
///
/// `#[repr(C)]` keeps the layout identical to the C struct so the C-ABI facade
/// can read the C `terms[]` array as a slice of these without copying.
#[repr(C)]
pub struct PolynomialTerm {
    /// Term degree, C field `deg` (`unsigned int`).
    pub deg: u32,
    /// Term coefficient, C field `coef` (`long`).
    pub coef: i64,
    /// Distributed divider per degree, C field `divider` (`long`).
    pub divider: i64,
    /// Divider leftover, C field `divider_leftover` (`long`).
    pub divider_leftover: i64,
}

/// C's `mult_frac(x, n, d)` = `x / d * n + (x % d) * n / d`, in
/// `include/linux/math.h`. Computes `x * n / d` without the intermediate
/// `x * n` that would overflow for large `x`.
#[inline]
fn mult_frac(x: i64, n: i64, d: i64) -> i64 {
    let q = x / d;
    let r = x % d;
    q.wrapping_mul(n)
        .wrapping_add(r.wrapping_mul(n).wrapping_div(d))
}

/// Evaluates a polynomial at `data`.
///
/// Counterpart of C's `polynomial_calc()`. `terms` must end with a term of
/// degree 0; the walk stops at (and includes) that term, exactly like C's
/// `do { ... } while ((term++)->deg);`.
///
/// # Examples
///
/// ```
/// use kernel::algo::polynomial::{polynomial_calc, PolynomialTerm};
/// // 2 * data^2 + 3 * data + 4, all dividers 1.
/// let terms = [
///     PolynomialTerm { deg: 2, coef: 2, divider: 1, divider_leftover: 1 },
///     PolynomialTerm { deg: 1, coef: 3, divider: 1, divider_leftover: 1 },
///     PolynomialTerm { deg: 0, coef: 4, divider: 1, divider_leftover: 1 },
/// ];
/// assert_eq!(polynomial_calc(&terms, 1, 10), 234);
/// ```
#[inline]
pub fn polynomial_calc(terms: &[PolynomialTerm], total_divider: i64, data: i64) -> i64 {
    // C: `long total_divider = poly->total_divider ?: 1;`
    let total_divider = if total_divider != 0 { total_divider } else { 1 };
    let mut ret = 0i64;
    let mut i = 0;

    loop {
        let term = &terms[i];

        // C: `tmp = term->coef;` then
        // `for (deg = 0; deg < term->deg; ++deg) tmp = mult_frac(tmp, data, term->divider);`
        let mut tmp = term.coef;
        for _ in 0..term.deg {
            tmp = mult_frac(tmp, data, term.divider);
        }

        // C: `ret += tmp / term->divider_leftover;`
        ret = ret.wrapping_add(tmp / term.divider_leftover);

        // C: `} while ((term++)->deg);`
        if term.deg == 0 {
            break;
        }
        i += 1;
    }

    // C: `return ret / total_divider;`
    ret / total_divider
}
