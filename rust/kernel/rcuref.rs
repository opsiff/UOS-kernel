// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the rcuref slowpaths implemented in kernel::algo::rcuref.
//!
//! lib/rcuref.c cannot call the Rust API directly: it goes through these
//! extern "C" symbols, and it keeps doing so, because the two exports it
//! carries stay in the C file.  With CONFIG_RUST=n the original C
//! implementation in lib/rcuref.c is used instead, so a kernel without Rust
//! support still links.

use core::ffi::c_uint;

use crate::algo::rcuref;
use crate::bindings;
use crate::sync::atomic::Atomic;

/// rcuref_get_slowpath(), C ABI entry point.
///
/// # Safety
///
/// reference must point to a valid rcuref_t whose embedded counter may be
/// accessed concurrently, exactly as C's rcuref_get_slowpath() requires.
#[no_mangle]
pub unsafe extern "C" fn rcuref_get_slowpath_rs(reference: *mut bindings::rcuref_t) -> bool {
    // SAFETY: reference is valid per the contract above; addr_of_mut! does
    // not dereference.  Atomic<i32> is layout-compatible with atomic_t's
    // counter field (sync/atomic.rs repr(transparent) over i32).
    let counter = unsafe { core::ptr::addr_of_mut!((*reference).refcnt.counter) };
    // SAFETY: counter points to the int inside a live atomic_t; Atomic is
    // transparent over i32, so the cast keeps the same address and
    // alignment.
    let atomic = unsafe { Atomic::from_ptr(counter) };
    rcuref::get_slowpath(atomic)
}

/// rcuref_put_slowpath(), C ABI entry point.
///
/// # Safety
///
/// reference must point to a valid rcuref_t.  cnt is the value returned by
/// the fastpath decrement and is passed through untouched, exactly as C's
/// rcuref_put_slowpath() requires.
#[no_mangle]
pub unsafe extern "C" fn rcuref_put_slowpath_rs(
    reference: *mut bindings::rcuref_t,
    cnt: c_uint,
) -> bool {
    // SAFETY: as in rcuref_get_slowpath_rs().
    let counter = unsafe { core::ptr::addr_of_mut!((*reference).refcnt.counter) };
    // SAFETY: as in rcuref_get_slowpath_rs().
    let atomic = unsafe { Atomic::from_ptr(counter) };
    rcuref::put_slowpath(atomic, cnt)
}
