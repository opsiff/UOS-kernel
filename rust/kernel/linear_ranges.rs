// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the linear range helpers, the C ABI facade for
//! `lib/linear_ranges.c`.
//!
//! A linear range maps a bounded selector interval to a value interval with
//! constant step.  The ten exported entry points mirror the functions of
//! `include/linux/linear_range.h`: counting values, reading a value for a
//! selector, and finding the selector for a value (lowest match, highest
//! match, or clamped inside the range), each with a single-range and an
//! array form.
//!
//! `lib/linear_ranges.c` cannot call the Rust API directly: it goes through
//! these `extern "C"` symbols, and it keeps doing so, because the C file
//! carries the `EXPORT_SYMBOL_GPL()`s.  With `CONFIG_RUST=n` the original
//! C implementation in `lib/linear_ranges.c` is used instead, so a kernel
//! without Rust support still links.
//!
//! `CONFIG_LINEAR_RANGES` is tristate, so unlike the boolean lib units the
//! `_rs` symbols stay in the automatic `rust_exports` GPL export
//! (rust/Makefile): with `CONFIG_LINEAR_RANGES=m` the module object
//! forwards to them in vmlinux, exactly like `polynomial_calc_rs`.
//!
//! The `linear_range` layout comes from bindgen
//! (`include/linux/linear_range.h`): four `unsigned int` fields, which
//! are `c_uint` on the Rust side.  The callers own that memory, so the two
//! sides cannot disagree on layout.
//!
//! # Divergence from C
//!
//! None.  The C bodies compute in `unsigned int` and the wrapping
//! arithmetic is preserved bit for bit with the `wrapping_*` operations,
//! including the implicit overflow of `linear_range_get_max_value()` when
//! a range would exceed the 32-bit value space.  The signed `int`
//! accumulator of `linear_range_values_in_range_array()` is mirrored with
//! the same `as c_int` bit casts.
//!
//! # Removal path
//!
//! `lib/linear_ranges.c` stays as the `CONFIG_RUST=n` fallback and the
//! `EXPORT_SYMBOL_GPL()` carrier.  The regulator, power supply, LED and
//! qcom SPM consumers and `lib/tests/test_linear_ranges.c` keep calling the
//! same exported names in both states, so whole-file deletion is only
//! possible after those consumers stop needing a C provider in a
//! `CONFIG_RUST=n` kernel.

use core::ffi::{c_int, c_uint};

use crate::bindings;
use crate::error::code::EINVAL;

/// `linear_range_values_in_range()`, C ABI entry point.
///
/// Returns the number of selector values covered by `r`.  A NULL range has
/// no values.
///
/// # Safety
///
/// `r` is either NULL or points to a live `linear_range`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn linear_range_values_in_range_rs(
    r: *const bindings::linear_range,
) -> c_uint {
    if r.is_null() {
        return 0;
    }
    // SAFETY: r is non-NULL here and points to a live linear_range per the
    // contract.
    unsafe { (*r).max_sel.wrapping_sub((*r).min_sel).wrapping_add(1) }
}

/// `linear_range_values_in_range_array()`, C ABI entry point.
///
/// Returns the sum of the selector counts of the first `ranges` entries of
/// `r`, or 0 as soon as an entry covers no values, exactly like the C
/// body.
///
/// # Safety
///
/// `r` must point to `ranges` live `linear_range` entries when
/// `ranges` is positive, exactly as the C implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn linear_range_values_in_range_array_rs(
    r: *const bindings::linear_range,
    ranges: c_int,
) -> c_uint {
    let mut values_in_range: c_int = 0;

    for i in 0..ranges {
        // SAFETY: i stays inside the caller-provided array.
        let values = unsafe { linear_range_values_in_range_rs(r.add(i as usize)) } as c_int;
        if values == 0 {
            return 0;
        }
        values_in_range = values_in_range.wrapping_add(values);
    }
    values_in_range as c_uint
}

/// `linear_range_get_max_value()`, C ABI entry point.
///
/// Returns the largest value of `r`.
///
/// # Safety
///
/// `r` must point to a live `linear_range`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn linear_range_get_max_value_rs(r: *const bindings::linear_range) -> c_uint {
    // SAFETY: r points to a live linear_range per the contract.
    unsafe {
        (*r).min.wrapping_add(
            (*r).max_sel
                .wrapping_sub((*r).min_sel)
                .wrapping_mul((*r).step),
        )
    }
}

/// `linear_range_get_value()`, C ABI entry point.
///
/// Writes to `val` the value of `r` for `selector` and returns 0, or
/// returns `-EINVAL` without touching `val` when `selector` lies
/// outside the selector interval.
///
/// # Safety
///
/// `r` must point to a live `linear_range` and `val` to a writable
/// `unsigned int`, exactly as the C implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn linear_range_get_value_rs(
    r: *const bindings::linear_range,
    selector: c_uint,
    val: *mut c_uint,
) -> c_int {
    // SAFETY: r points to a live linear_range per the contract.
    let (min, min_sel, max_sel, step) =
        unsafe { ((*r).min, (*r).min_sel, (*r).max_sel, (*r).step) };

    if min_sel > selector || max_sel < selector {
        return EINVAL.to_errno();
    }
    // SAFETY: val is a writable unsigned int per the contract.
    unsafe { *val = min.wrapping_add(selector.wrapping_sub(min_sel).wrapping_mul(step)) };
    0
}

/// `linear_range_get_value_array()`, C ABI entry point.
///
/// Writes to `val` the value of the first entry of `r` whose selector
/// interval contains `selector` and returns 0, or returns `-EINVAL`
/// without touching `val` when no entry matches.
///
/// # Safety
///
/// `r` must point to `ranges` live `linear_range` entries when
/// `ranges` is positive and `val` must point to a writable
/// `unsigned int`, exactly as the C implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn linear_range_get_value_array_rs(
    r: *const bindings::linear_range,
    ranges: c_int,
    selector: c_uint,
    val: *mut c_uint,
) -> c_int {
    for i in 0..ranges {
        // SAFETY: i stays inside the caller-provided array.
        let (min_sel, max_sel) = unsafe {
            let ri = r.add(i as usize);
            ((*ri).min_sel, (*ri).max_sel)
        };
        if min_sel <= selector && max_sel >= selector {
            // SAFETY: the interval check above makes the single-range call
            // succeed, so it writes *val.
            return unsafe { linear_range_get_value_rs(r.add(i as usize), selector, val) };
        }
    }
    EINVAL.to_errno()
}

/// `linear_range_get_selector_low()`, C ABI entry point.
///
/// Writes to `selector` the selector whose value is the closest match for
/// `val`, matching values equal to or smaller than `val`, and to
/// `found` whether `val` lies inside the range.  Returns 0 on success
/// and `-EINVAL` when `val` is smaller than the range minimum.
///
/// # Safety
///
/// `r` must point to a live `linear_range`, `selector` to a writable
/// `unsigned int` and `found` to a writable `bool`, exactly as the C
/// implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn linear_range_get_selector_low_rs(
    r: *const bindings::linear_range,
    val: c_uint,
    selector: *mut c_uint,
    found: *mut bool,
) -> c_int {
    // SAFETY: found is a writable bool per the contract.
    unsafe { *found = false };
    // SAFETY: r points to a live linear_range per the contract.
    let (min, min_sel, max_sel, step) =
        unsafe { ((*r).min, (*r).min_sel, (*r).max_sel, (*r).step) };

    if min > val {
        return EINVAL.to_errno();
    }

    // SAFETY: r is valid per the contract; the call only reads r.
    if unsafe { linear_range_get_max_value_rs(r) } < val {
        // SAFETY: selector is a writable unsigned int per the contract.
        unsafe { *selector = max_sel };
        return 0;
    }

    // SAFETY: found and selector are writable per the contract.
    unsafe {
        *found = true;
        if step == 0 {
            *selector = min_sel;
        } else {
            *selector = val
                .wrapping_sub(min)
                .wrapping_div(step)
                .wrapping_add(min_sel);
        }
    }
    0
}

/// `linear_range_get_selector_low_array()`, C ABI entry point.
///
/// Scans the first `ranges` entries of `r` with
/// `linear_range_get_selector_low()`, keeping the last successful
/// `selector` and stopping at the first entry that contains `val`.
/// Returns 0 once any entry matched and `-EINVAL` otherwise.
///
/// # Safety
///
/// `r` must point to `ranges` live `linear_range` entries when
/// `ranges` is positive, `selector` must point to a writable
/// `unsigned int` and `found` to a writable `bool`, exactly as the C
/// implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn linear_range_get_selector_low_array_rs(
    r: *const bindings::linear_range,
    ranges: c_int,
    val: c_uint,
    selector: *mut c_uint,
    found: *mut bool,
) -> c_int {
    let mut ret: c_int = EINVAL.to_errno();

    for i in 0..ranges {
        // SAFETY: i stays inside the caller-provided array and the out
        // pointers are writable per the contract.
        let tmpret =
            unsafe { linear_range_get_selector_low_rs(r.add(i as usize), val, selector, found) };
        if tmpret == 0 {
            ret = 0;
        }
        // SAFETY: found is a writable bool per the contract.
        if unsafe { *found } {
            break;
        }
    }
    ret
}

/// `linear_range_get_selector_high()`, C ABI entry point.
///
/// Writes to `selector` the selector whose value is the closest match for
/// `val`, matching values equal to or greater than `val`, and to
/// `found` whether `val` lies inside the range.  Returns 0 on success
/// and `-EINVAL` when `val` is greater than the range maximum.
///
/// # Safety
///
/// `r` must point to a live `linear_range`, `selector` to a writable
/// `unsigned int` and `found` to a writable `bool`, exactly as the C
/// implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn linear_range_get_selector_high_rs(
    r: *const bindings::linear_range,
    val: c_uint,
    selector: *mut c_uint,
    found: *mut bool,
) -> c_int {
    // SAFETY: found is a writable bool per the contract.
    unsafe { *found = false };
    // SAFETY: r points to a live linear_range per the contract.
    let (min, min_sel, max_sel, step) =
        unsafe { ((*r).min, (*r).min_sel, (*r).max_sel, (*r).step) };

    // SAFETY: r is valid per the contract; the call only reads r.
    if unsafe { linear_range_get_max_value_rs(r) } < val {
        return EINVAL.to_errno();
    }

    if min > val {
        // SAFETY: selector is a writable unsigned int per the contract.
        unsafe { *selector = min_sel };
        return 0;
    }

    // SAFETY: found and selector are writable per the contract.
    unsafe {
        *found = true;
        if step == 0 {
            *selector = max_sel;
        } else {
            *selector = val
                .wrapping_sub(min)
                .wrapping_add(step.wrapping_sub(1))
                .wrapping_div(step)
                .wrapping_add(min_sel);
        }
    }
    0
}

/// `linear_range_get_selector_high_array()`, C ABI entry point.
///
/// Scans the first `ranges` entries of `r` with
/// `linear_range_get_selector_high()` and returns the result of the first
/// successful entry, or `-EINVAL` when no entry matches.
///
/// # Safety
///
/// `r` must point to `ranges` live `linear_range` entries when
/// `ranges` is positive, `selector` must point to a writable
/// `unsigned int` and `found` to a writable `bool`, exactly as the C
/// implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn linear_range_get_selector_high_array_rs(
    r: *const bindings::linear_range,
    ranges: c_int,
    val: c_uint,
    selector: *mut c_uint,
    found: *mut bool,
) -> c_int {
    for i in 0..ranges {
        // SAFETY: i stays inside the caller-provided array and the out
        // pointers are writable per the contract.
        let ret =
            unsafe { linear_range_get_selector_high_rs(r.add(i as usize), val, selector, found) };
        if ret == 0 {
            return 0;
        }
    }
    EINVAL.to_errno()
}

/// `linear_range_get_selector_within()`, C ABI entry point.
///
/// Writes to `selector` the closest match for `val` inside the range,
/// clamped to the boundary selectors, exactly like the C body.
///
/// # Safety
///
/// `r` must point to a live `linear_range` and `selector` to a
/// writable `unsigned int`, exactly as the C implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn linear_range_get_selector_within_rs(
    r: *const bindings::linear_range,
    val: c_uint,
    selector: *mut c_uint,
) {
    // SAFETY: r points to a live linear_range per the contract.
    let (min, min_sel, max_sel, step) =
        unsafe { ((*r).min, (*r).min_sel, (*r).max_sel, (*r).step) };

    if min > val {
        // SAFETY: selector is a writable unsigned int per the contract.
        unsafe { *selector = min_sel };
        return;
    }

    // SAFETY: r is valid per the contract; the call only reads r.
    if unsafe { linear_range_get_max_value_rs(r) } < val {
        // SAFETY: selector is a writable unsigned int per the contract.
        unsafe { *selector = max_sel };
        return;
    }

    // SAFETY: selector is a writable unsigned int per the contract.
    unsafe {
        if step == 0 {
            *selector = min_sel;
        } else {
            *selector = val
                .wrapping_sub(min)
                .wrapping_div(step)
                .wrapping_add(min_sel);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RANGE1_MIN: c_uint = 10;
    const RANGE1_MIN_SEL: c_uint = 2;
    const RANGE1_STEP: c_uint = 10;
    const RANGE2_MIN: c_uint = 100;
    const RANGE2_MIN_SEL: c_uint = 7;
    const RANGE2_STEP: c_uint = 50;

    fn testr() -> [bindings::linear_range; 2] {
        [
            bindings::linear_range {
                min: RANGE1_MIN,
                min_sel: RANGE1_MIN_SEL,
                max_sel: RANGE1_MIN_SEL + 4,
                step: RANGE1_STEP,
            },
            bindings::linear_range {
                min: RANGE2_MIN,
                min_sel: RANGE2_MIN_SEL,
                max_sel: RANGE2_MIN_SEL + 3,
                step: RANGE2_STEP,
            },
        ]
    }

    /// Mirrors range_test_get_value_amount() of lib/tests/test_linear_ranges.c.
    #[test]
    fn get_value_amount() {
        let r = testr();
        assert_eq!(
            unsafe { linear_range_values_in_range_array_rs(r.as_ptr(), 2) },
            9
        );
    }

    /// Mirrors range_test_get_value() of lib/tests/test_linear_ranges.c.
    #[test]
    fn get_value() {
        let r = testr();
        let mut val: c_uint = 0;
        for i in 0..5 {
            let sel = RANGE1_MIN_SEL + i;
            assert_eq!(
                unsafe { linear_range_get_value_array_rs(r.as_ptr(), 2, sel, &mut val) },
                0
            );
            assert_eq!(val, RANGE1_MIN + RANGE1_STEP * i);
        }
        for i in 0..4 {
            let sel = RANGE2_MIN_SEL + i;
            assert_eq!(
                unsafe { linear_range_get_value_array_rs(r.as_ptr(), 2, sel, &mut val) },
                0
            );
            assert_eq!(val, RANGE2_MIN + RANGE2_STEP * i);
        }
        assert_ne!(
            unsafe { linear_range_get_value_array_rs(r.as_ptr(), 2, RANGE2_MIN_SEL + 4, &mut val) },
            0
        );
    }

    /// Mirrors range_test_get_selector_high() of lib/tests/test_linear_ranges.c.
    #[test]
    fn get_selector_high() {
        let r = testr();
        let mut sel: c_uint = 0;
        let mut found = false;
        for i in 0..5 {
            assert_eq!(
                unsafe {
                    linear_range_get_selector_high_rs(
                        r.as_ptr(),
                        RANGE1_MIN + RANGE1_STEP * i,
                        &mut sel,
                        &mut found,
                    )
                },
                0
            );
            assert_eq!(sel, RANGE1_MIN_SEL + i);
            assert!(found);
        }
        assert!(
            unsafe {
                linear_range_get_selector_high_rs(r.as_ptr(), RANGE1_MIN + 41, &mut sel, &mut found)
            } <= 0
        );
        assert_eq!(
            unsafe {
                linear_range_get_selector_high_rs(r.as_ptr(), RANGE1_MIN - 1, &mut sel, &mut found)
            },
            0
        );
        assert!(!found);
        assert_eq!(sel, RANGE1_MIN_SEL);
    }

    /// Mirrors range_test_get_selector_low() of lib/tests/test_linear_ranges.c.
    #[test]
    fn get_selector_low() {
        let r = testr();
        let mut sel: c_uint = 0;
        let mut found = false;
        for i in 0..5 {
            assert_eq!(
                unsafe {
                    linear_range_get_selector_low_array_rs(
                        r.as_ptr(),
                        2,
                        RANGE1_MIN + RANGE1_STEP * i,
                        &mut sel,
                        &mut found,
                    )
                },
                0
            );
            assert_eq!(sel, RANGE1_MIN_SEL + i);
            assert!(found);
        }
        for i in 0..4 {
            assert_eq!(
                unsafe {
                    linear_range_get_selector_low_array_rs(
                        r.as_ptr(),
                        2,
                        RANGE2_MIN + RANGE2_STEP * i,
                        &mut sel,
                        &mut found,
                    )
                },
                0
            );
            assert_eq!(sel, RANGE2_MIN_SEL + i);
            assert!(found);
        }
        assert_eq!(
            unsafe {
                linear_range_get_selector_low_array_rs(
                    r.as_ptr(),
                    2,
                    RANGE2_MIN + RANGE2_STEP * 3 + 1,
                    &mut sel,
                    &mut found,
                )
            },
            0
        );
        assert_eq!(sel, RANGE2_MIN_SEL + 3);
        assert!(!found);
    }
}
