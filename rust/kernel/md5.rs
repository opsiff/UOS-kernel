// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the MD5 implementation in `kernel::algo::md5`.
//!
//! lib/crypto/md5.c cannot call the Rust API directly: it goes through
//! these extern "C" symbols, and it keeps doing so, because the C file
//! carries the EXPORT_SYMBOL_GPLs.  With CONFIG_RUST=n the original C
//! implementation in lib/crypto/md5.c is used instead, so a kernel without
//! Rust support still links.

use crate::algo::md5;
use crate::bindings;

/// md5_init(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a writable md5_ctx the caller allocated.
#[no_mangle]
pub unsafe extern "C" fn md5_init_rs(ctx: *mut bindings::md5_ctx) {
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    md5::md5_init(ctx);
}

/// md5_update(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a valid md5_ctx, initialized by the caller.  data must
/// be valid for len bytes when len is non-zero.  A zero len is answered
/// without reading data, matching the C early exit.
#[no_mangle]
pub unsafe extern "C" fn md5_update_rs(ctx: *mut bindings::md5_ctx, data: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: len is non-zero, so the caller handed in a buffer of at least
    // len bytes at data per the C ABI.
    let data = unsafe { core::slice::from_raw_parts(data, len) };
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    md5::md5_update(ctx, data);
}

/// md5_final(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a valid md5_ctx, initialized by the caller.  out must
/// be writable for MD5_DIGEST_SIZE bytes.
#[no_mangle]
pub unsafe extern "C" fn md5_final_rs(ctx: *mut bindings::md5_ctx, out: *mut u8) {
    // SAFETY: out holds MD5_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, md5::MD5_DIGEST_SIZE) };
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    md5::md5_final(ctx, out);
}

/// md5(), C ABI entry point.
///
/// # Safety
///
/// data must be valid for len bytes when len is non-zero; a zero len is
/// answered without reading data, matching the C early exit.  out must be
/// writable for MD5_DIGEST_SIZE bytes.
#[no_mangle]
pub unsafe extern "C" fn md5_rs(data: *const u8, len: usize, out: *mut u8) {
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: len is non-zero, so the caller handed in a buffer of at
        // least len bytes at data per the C ABI.
        unsafe { core::slice::from_raw_parts(data, len) }
    };
    // SAFETY: out holds MD5_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, md5::MD5_DIGEST_SIZE) };
    md5::md5(data, out);
}

/// hmac_md5_preparekey(), C ABI entry point.
///
/// # Safety
///
/// key must point to a writable hmac_md5_key the caller allocated.  raw_key
/// must be valid for raw_key_len bytes when raw_key_len is non-zero; a zero
/// length is answered without reading, matching the C memcpy early exit.
#[no_mangle]
pub unsafe extern "C" fn hmac_md5_preparekey_rs(
    key: *mut bindings::hmac_md5_key,
    raw_key: *const u8,
    raw_key_len: usize,
) {
    let raw_key = if raw_key_len == 0 {
        &[][..]
    } else {
        // SAFETY: raw_key_len is non-zero, so the caller handed in a buffer
        // of at least raw_key_len bytes at raw_key per the C ABI.
        unsafe { core::slice::from_raw_parts(raw_key, raw_key_len) }
    };
    // SAFETY: key points at the caller-owned key structure.
    let key = unsafe { &mut *key };
    md5::hmac_md5_preparekey(key, raw_key);
}

/// hmac_md5_init(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a writable hmac_md5_ctx the caller allocated.  key must
/// point to an hmac_md5_key prepared by hmac_md5_preparekey().
#[no_mangle]
pub unsafe extern "C" fn hmac_md5_init_rs(
    ctx: *mut bindings::hmac_md5_ctx,
    key: *const bindings::hmac_md5_key,
) {
    // SAFETY: key points at the prepared key; ctx points at the caller-owned
    // context for this operation.
    unsafe { md5::hmac_md5_init(&mut *ctx, &*key) };
}

/// hmac_md5_init_usingrawkey(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a writable hmac_md5_ctx the caller allocated.  raw_key
/// must be valid for raw_key_len bytes when raw_key_len is non-zero; a zero
/// length is answered without reading, matching the C memcpy early exit.
#[no_mangle]
pub unsafe extern "C" fn hmac_md5_init_usingrawkey_rs(
    ctx: *mut bindings::hmac_md5_ctx,
    raw_key: *const u8,
    raw_key_len: usize,
) {
    let raw_key = if raw_key_len == 0 {
        &[][..]
    } else {
        // SAFETY: raw_key_len is non-zero, so the caller handed in a buffer
        // of at least raw_key_len bytes at raw_key per the C ABI.
        unsafe { core::slice::from_raw_parts(raw_key, raw_key_len) }
    };
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    md5::hmac_md5_init_usingrawkey(ctx, raw_key);
}

/// hmac_md5_final(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a valid hmac_md5_ctx, initialized by the caller.  out
/// must be writable for MD5_DIGEST_SIZE bytes.
#[no_mangle]
pub unsafe extern "C" fn hmac_md5_final_rs(ctx: *mut bindings::hmac_md5_ctx, out: *mut u8) {
    // SAFETY: out holds MD5_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, md5::MD5_DIGEST_SIZE) };
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    md5::hmac_md5_final(ctx, out);
}

/// hmac_md5(), C ABI entry point.
///
/// # Safety
///
/// key must point to an hmac_md5_key prepared by hmac_md5_preparekey().
/// data must be valid for data_len bytes when data_len is non-zero; a zero
/// length is answered without reading, matching the C early exit.  out must
/// be writable for MD5_DIGEST_SIZE bytes.
#[no_mangle]
pub unsafe extern "C" fn hmac_md5_rs(
    key: *const bindings::hmac_md5_key,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
) {
    let data = if data_len == 0 {
        &[][..]
    } else {
        // SAFETY: data_len is non-zero, so the caller handed in a buffer of
        // at least data_len bytes at data per the C ABI.
        unsafe { core::slice::from_raw_parts(data, data_len) }
    };
    // SAFETY: out holds MD5_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, md5::MD5_DIGEST_SIZE) };
    // SAFETY: key points at the prepared key.
    md5::hmac_md5(unsafe { &*key }, data, out);
}

/// hmac_md5_usingrawkey(), C ABI entry point.
///
/// # Safety
///
/// raw_key must be valid for raw_key_len bytes when raw_key_len is non-zero;
/// a zero length is answered without reading, matching the C memcpy early
/// exit.  data must be valid for data_len bytes when data_len is non-zero;
/// a zero length is answered without reading.  out must be writable for
/// MD5_DIGEST_SIZE bytes.
#[no_mangle]
pub unsafe extern "C" fn hmac_md5_usingrawkey_rs(
    raw_key: *const u8,
    raw_key_len: usize,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
) {
    let raw_key = if raw_key_len == 0 {
        &[][..]
    } else {
        // SAFETY: raw_key_len is non-zero, so the caller handed in a buffer
        // of at least raw_key_len bytes at raw_key per the C ABI.
        unsafe { core::slice::from_raw_parts(raw_key, raw_key_len) }
    };
    let data = if data_len == 0 {
        &[][..]
    } else {
        // SAFETY: data_len is non-zero, so the caller handed in a buffer of
        // at least data_len bytes at data per the C ABI.
        unsafe { core::slice::from_raw_parts(data, data_len) }
    };
    // SAFETY: out holds MD5_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, md5::MD5_DIGEST_SIZE) };
    md5::hmac_md5_usingrawkey(raw_key, data, out);
}
