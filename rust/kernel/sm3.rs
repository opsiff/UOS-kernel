// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the SM3 implementation in kernel::algo::sm3.
//!
//! lib/crypto/sm3.c cannot call the Rust API directly: it goes through
//! these extern "C" symbols, and it keeps doing so, because the C file
//! carries the EXPORT_SYMBOL_GPLs.  With CONFIG_RUST=n the original C
//! implementation in lib/crypto/sm3.c is used instead, so a kernel without
//! Rust support still links.

use crate::algo::sm3;
use crate::bindings;

/// sm3_init(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a valid sm3_ctx owned by the caller.
#[no_mangle]
pub unsafe extern "C" fn sm3_init_rs(ctx: *mut bindings::sm3_ctx) {
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    sm3::sm3_init(ctx);
}

/// sm3_update(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a valid sm3_ctx, initialized by the caller.  data must
/// be valid for len bytes when len is non-zero; a zero len is answered
/// without reading data.
#[no_mangle]
pub unsafe extern "C" fn sm3_update_rs(ctx: *mut bindings::sm3_ctx, data: *const u8, len: usize) {
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: len is non-zero, so the caller handed in a buffer of at
        // least len bytes at data per the C ABI.
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    sm3::sm3_update(ctx, data);
}

/// sm3_final(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a valid sm3_ctx, initialized by the caller.  out must
/// be writable for SM3_DIGEST_SIZE bytes.
#[no_mangle]
pub unsafe extern "C" fn sm3_final_rs(ctx: *mut bindings::sm3_ctx, out: *mut u8) {
    // SAFETY: out holds SM3_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, sm3::SM3_DIGEST_SIZE) };
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    sm3::sm3_final(ctx, out);
}

/// sm3(), C ABI entry point.
///
/// # Safety
///
/// data must be valid for len bytes when len is non-zero; a zero len is
/// answered without reading data.  out must be writable for SM3_DIGEST_SIZE
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn sm3_rs(data: *const u8, len: usize, out: *mut u8) {
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: len is non-zero, so the caller handed in a buffer of at
        // least len bytes at data per the C ABI.
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    // SAFETY: out holds SM3_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, sm3::SM3_DIGEST_SIZE) };
    sm3::sm3(data, out);
}
