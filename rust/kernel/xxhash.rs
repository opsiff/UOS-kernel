// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the xxHash implementation in `kernel::algo::xxhash`.
//!
//! `lib/xxhash.c` cannot call the Rust API directly: it goes through these
//! `extern "C"` symbols, and it keeps doing so, because the five exports it
//! carries are plain `EXPORT_SYMBOL()` while Rust's automatic export is
//! GPL-only (see the `algo` module documentation). With `CONFIG_RUST=n` the
//! original C implementation in `lib/xxhash.c` is used instead, so a kernel
//! without Rust support still links.

use core::ffi::c_void;

use crate::algo::xxhash::{xxh32, xxh64, xxh64_digest, xxh64_reset, xxh64_update, Xxh64State};
use crate::bindings;

/// xxh32(), C ABI entry point.
///
/// # Safety
///
/// `input` must be valid for `length` bytes when `length` is non-zero. C
/// `xxh32()` has no NULL check and never dereferences a zero-length input, so
/// a zero length is answered without reading.
#[no_mangle]
pub unsafe extern "C" fn xxh32_rs(input: *const c_void, length: usize, seed: u32) -> u32 {
    if length == 0 {
        return xxh32(&[], seed);
    }
    // SAFETY: `length > 0`, so the caller handed in a buffer of at least
    // `length` bytes at `input` per the C ABI.
    let input = unsafe { core::slice::from_raw_parts(input.cast::<u8>(), length) };
    xxh32(input, seed)
}

/// xxh64(), C ABI entry point.
///
/// # Safety
///
/// `input` must be valid for `length` bytes when `length` is non-zero. C
/// `xxh64()` has no NULL check and never dereferences a zero-length input, so
/// a zero length is answered without reading.
#[no_mangle]
pub unsafe extern "C" fn xxh64_rs(input: *const c_void, length: usize, seed: u64) -> u64 {
    if length == 0 {
        return xxh64(&[], seed);
    }
    // SAFETY: `length > 0`, so the caller handed in a buffer of at least
    // `length` bytes at `input` per the C ABI.
    let input = unsafe { core::slice::from_raw_parts(input.cast::<u8>(), length) };
    xxh64(input, seed)
}

/// xxh64_reset(), C ABI entry point.
///
/// # Safety
///
/// `state` must point to the writable `struct xxh64_state` the C caller
/// allocated, with at least `sizeof(struct xxh64_state)` bytes.
#[no_mangle]
pub unsafe extern "C" fn xxh64_reset_rs(state: *mut bindings::xxh64_state, seed: u64) {
    // SAFETY: Xxh64State keeps the C field order and types of
    // `struct xxh64_state` (include/linux/xxhash.h), so the cast keeps the
    // same field offsets; reset writes every field, so no prior state
    // initialization is needed.
    let state = unsafe { &mut *state.cast::<Xxh64State>() };
    xxh64_reset(state, seed);
}

/// xxh64_update(), C ABI entry point.
///
/// # Safety
///
/// `state` must point to the writable `struct xxh64_state` the C caller
/// allocated. `input` must be valid for `length` bytes unless it is NULL,
/// which C rejects with -EINVAL before touching the state.
#[no_mangle]
pub unsafe extern "C" fn xxh64_update_rs(
    state: *mut bindings::xxh64_state,
    input: *const c_void,
    length: usize,
) -> crate::ffi::c_int {
    if input.is_null() {
        // Mirrors lib/xxhash.c: a NULL input is rejected before the length
        // is added to the state.
        return crate::error::code::EINVAL.to_errno();
    }
    // SAFETY: as in xxh64_reset_rs.
    let state = unsafe { &mut *state.cast::<Xxh64State>() };
    if length == 0 {
        return 0;
    }
    // SAFETY: `input` is non-null and the caller made `length` bytes valid.
    let input = unsafe { core::slice::from_raw_parts(input.cast::<u8>(), length) };
    xxh64_update(state, input);
    0
}

/// xxh64_digest(), C ABI entry point.
///
/// # Safety
///
/// `state` must point to a `struct xxh64_state` initialized by
/// `xxh64_reset()`. The digest only reads the state.
#[no_mangle]
pub unsafe extern "C" fn xxh64_digest_rs(state: *const bindings::xxh64_state) -> u64 {
    // SAFETY: as in xxh64_reset_rs.
    let state = unsafe { &*state.cast::<Xxh64State>() };
    xxh64_digest(state)
}
