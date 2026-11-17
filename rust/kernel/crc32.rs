// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the CRC32 implementation in `kernel::algo::crc32table`.
//!
//! This is C's permanent way in. `lib/crc/crc32-main.c` cannot call the Rust
//! API directly: it goes through these `extern "C"` symbols, and it keeps
//! doing so, because the three exports it carries are plain `EXPORT_SYMBOL()`
//! while Rust's automatic export is GPL-only (see the `algo` module
//! documentation). With `CONFIG_RUST=n` the original C implementation in
//! `lib/crc/crc32-main.c` is used instead, so a kernel without Rust support
//! still links.

use core::ffi::c_void;

use crate::algo::crc32table::{crc32_be_base, crc32_le_base, crc32c_base};

/// crc32_le(), C ABI entry point.
///
/// # Safety
///
/// `p` must be valid for `len` bytes when `len` is non-zero. A `len` of zero
/// short-circuits before any dereference, matching the C base function's
/// `while (len--)`.
#[no_mangle]
pub unsafe extern "C" fn crc32_le_rs(crc: u32, p: *const c_void, len: usize) -> u32 {
    if len == 0 {
        return crc;
    }
    // SAFETY: `len > 0`, so the caller handed in a buffer of at least `len`
    // bytes at `p` per the C ABI.
    let p = unsafe { core::slice::from_raw_parts(p.cast::<u8>(), len) };
    crc32_le_base(crc, p)
}

/// crc32_be(), C ABI entry point.
///
/// # Safety
///
/// `p` must be valid for `len` bytes when `len` is non-zero. A `len` of zero
/// short-circuits before any dereference, matching the C base function's
/// `while (len--)`.
#[no_mangle]
pub unsafe extern "C" fn crc32_be_rs(crc: u32, p: *const c_void, len: usize) -> u32 {
    if len == 0 {
        return crc;
    }
    // SAFETY: `len > 0`, so the caller handed in a buffer of at least `len`
    // bytes at `p` per the C ABI.
    let p = unsafe { core::slice::from_raw_parts(p.cast::<u8>(), len) };
    crc32_be_base(crc, p)
}

/// crc32c(), C ABI entry point.
///
/// # Safety
///
/// `p` must be valid for `len` bytes when `len` is non-zero. A `len` of zero
/// short-circuits before any dereference, matching the C base function's
/// `while (len--)`.
#[no_mangle]
pub unsafe extern "C" fn crc32c_rs(crc: u32, p: *const c_void, len: usize) -> u32 {
    if len == 0 {
        return crc;
    }
    // SAFETY: `len > 0`, so the caller handed in a buffer of at least `len`
    // bytes at `p` per the C ABI.
    let p = unsafe { core::slice::from_raw_parts(p.cast::<u8>(), len) };
    crc32c_base(crc, p)
}
