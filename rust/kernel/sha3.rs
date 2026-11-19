// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the SHA-3 implementation in kernel::algo::sha3.
//!
//! lib/crypto/sha3.c cannot call the Rust API directly: it goes through
//! these extern "C" symbols, and it keeps doing so, because the C file
//! carries the EXPORT_SYMBOL_GPLs.  With CONFIG_RUST=n the original C
//! implementation in lib/crypto/sha3.c is used instead, so a kernel without
//! Rust support still links.

use crate::algo::sha3;
use crate::bindings;

/// __sha3_update(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a valid __sha3_ctx, initialized by the caller.  data
/// must be valid for in_len bytes when in_len is non-zero; a zero in_len is
/// answered without reading data, and the call still reaches the core so
/// the squeezing warning and the zero-length state transitions match the C.
#[no_mangle]
pub unsafe extern "C" fn __sha3_update_rs(
    ctx: *mut bindings::__sha3_ctx,
    data: *const u8,
    in_len: usize,
) {
    let data = if in_len == 0 {
        &[][..]
    } else {
        // SAFETY: in_len is non-zero, so the caller handed in a buffer of at
        // least in_len bytes at data per the C ABI.
        unsafe { core::slice::from_raw_parts(data, in_len) }
    };
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    sha3::sha3_update(ctx, data);
}

/// sha3_final(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a valid sha3_ctx, initialized by the caller.  out must
/// be writable for ctx->digest_size bytes, the size the caller initialized
/// the context with.
#[no_mangle]
pub unsafe extern "C" fn sha3_final_rs(ctx: *mut bindings::sha3_ctx, out: *mut u8) {
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    let digest_size = ctx.ctx.digest_size as usize;
    // SAFETY: out holds digest_size writable bytes per the C ABI; a zero
    // digest size is answered without touching out, matching the C memcpy.
    let out = if digest_size == 0 {
        &mut [][..]
    } else {
        unsafe { core::slice::from_raw_parts_mut(out, digest_size) }
    };
    sha3::sha3_final(ctx, out);
}

/// shake_squeeze(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a valid shake_ctx, initialized by the caller.  out
/// must be writable for out_len bytes.
#[no_mangle]
pub unsafe extern "C" fn shake_squeeze_rs(
    ctx: *mut bindings::shake_ctx,
    out: *mut u8,
    out_len: usize,
) {
    // SAFETY: out holds out_len writable bytes per the C ABI; a zero
    // out_len is answered without touching out, and the squeeze still runs
    // its first-squeeze state transitions like the C.
    let out = if out_len == 0 {
        &mut [][..]
    } else {
        unsafe { core::slice::from_raw_parts_mut(out, out_len) }
    };
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    sha3::shake_squeeze(ctx, out);
}

/// sha3_224(), C ABI entry point.
///
/// # Safety
///
/// data must be valid for in_len bytes when in_len is non-zero; a zero
/// in_len is answered without reading data, matching the C early paths.
/// out must be writable for SHA3_224_DIGEST_SIZE bytes.
#[no_mangle]
pub unsafe extern "C" fn sha3_224_rs(data: *const u8, in_len: usize, out: *mut u8) {
    let data = if in_len == 0 {
        &[][..]
    } else {
        // SAFETY: in_len is non-zero, so the caller handed in a buffer of
        // at least in_len bytes at data per the C ABI.
        unsafe { core::slice::from_raw_parts(data, in_len) }
    };
    // SAFETY: out holds SHA3_224_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, sha3::SHA3_224_DIGEST_SIZE) };
    sha3::sha3_224(data, out);
}

/// sha3_256(), C ABI entry point.
///
/// # Safety
///
/// data must be valid for in_len bytes when in_len is non-zero; a zero
/// in_len is answered without reading data.  out must be writable for
/// SHA3_256_DIGEST_SIZE bytes.
#[no_mangle]
pub unsafe extern "C" fn sha3_256_rs(data: *const u8, in_len: usize, out: *mut u8) {
    let data = if in_len == 0 {
        &[][..]
    } else {
        // SAFETY: in_len is non-zero, so the caller handed in a buffer of
        // at least in_len bytes at data per the C ABI.
        unsafe { core::slice::from_raw_parts(data, in_len) }
    };
    // SAFETY: out holds SHA3_256_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, sha3::SHA3_256_DIGEST_SIZE) };
    sha3::sha3_256(data, out);
}

/// sha3_384(), C ABI entry point.
///
/// # Safety
///
/// data must be valid for in_len bytes when in_len is non-zero; a zero
/// in_len is answered without reading data.  out must be writable for
/// SHA3_384_DIGEST_SIZE bytes.
#[no_mangle]
pub unsafe extern "C" fn sha3_384_rs(data: *const u8, in_len: usize, out: *mut u8) {
    let data = if in_len == 0 {
        &[][..]
    } else {
        // SAFETY: in_len is non-zero, so the caller handed in a buffer of
        // at least in_len bytes at data per the C ABI.
        unsafe { core::slice::from_raw_parts(data, in_len) }
    };
    // SAFETY: out holds SHA3_384_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, sha3::SHA3_384_DIGEST_SIZE) };
    sha3::sha3_384(data, out);
}

/// sha3_512(), C ABI entry point.
///
/// # Safety
///
/// data must be valid for in_len bytes when in_len is non-zero; a zero
/// in_len is answered without reading data.  out must be writable for
/// SHA3_512_DIGEST_SIZE bytes.
#[no_mangle]
pub unsafe extern "C" fn sha3_512_rs(data: *const u8, in_len: usize, out: *mut u8) {
    let data = if in_len == 0 {
        &[][..]
    } else {
        // SAFETY: in_len is non-zero, so the caller handed in a buffer of
        // at least in_len bytes at data per the C ABI.
        unsafe { core::slice::from_raw_parts(data, in_len) }
    };
    // SAFETY: out holds SHA3_512_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, sha3::SHA3_512_DIGEST_SIZE) };
    sha3::sha3_512(data, out);
}

/// shake128(), C ABI entry point.
///
/// # Safety
///
/// data must be valid for in_len bytes when in_len is non-zero; a zero
/// in_len is answered without reading data.  out must be writable for
/// out_len bytes.
#[no_mangle]
pub unsafe extern "C" fn shake128_rs(data: *const u8, in_len: usize, out: *mut u8, out_len: usize) {
    let data = if in_len == 0 {
        &[][..]
    } else {
        // SAFETY: in_len is non-zero, so the caller handed in a buffer of
        // at least in_len bytes at data per the C ABI.
        unsafe { core::slice::from_raw_parts(data, in_len) }
    };
    // SAFETY: out holds out_len writable bytes per the C ABI; a zero
    // out_len is answered without touching out, matching the C.
    let out = if out_len == 0 {
        &mut [][..]
    } else {
        unsafe { core::slice::from_raw_parts_mut(out, out_len) }
    };
    sha3::shake128(data, out);
}

/// shake256(), C ABI entry point.
///
/// # Safety
///
/// data must be valid for in_len bytes when in_len is non-zero; a zero
/// in_len is answered without reading data.  out must be writable for
/// out_len bytes.
#[no_mangle]
pub unsafe extern "C" fn shake256_rs(data: *const u8, in_len: usize, out: *mut u8, out_len: usize) {
    let data = if in_len == 0 {
        &[][..]
    } else {
        // SAFETY: in_len is non-zero, so the caller handed in a buffer of
        // at least in_len bytes at data per the C ABI.
        unsafe { core::slice::from_raw_parts(data, in_len) }
    };
    // SAFETY: out holds out_len writable bytes per the C ABI; a zero
    // out_len is answered without touching out, matching the C.
    let out = if out_len == 0 {
        &mut [][..]
    } else {
        unsafe { core::slice::from_raw_parts_mut(out, out_len) }
    };
    sha3::shake256(data, out);
}
