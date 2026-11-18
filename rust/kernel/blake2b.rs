// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the BLAKE2b implementation in kernel::algo::blake2b.
//!
//! lib/crypto/blake2b.c cannot call the Rust API directly: it goes through
//! these extern "C" symbols, and it keeps doing so, because the two exports
//! it carries are plain EXPORT_SYMBOL() while the automatic export of Rust
//! symbols is GPL-only (see the algo module documentation).  With
//! CONFIG_RUST=n the original C implementation in lib/crypto/blake2b.c is
//! used instead, so a kernel without Rust support still links.

use crate::algo::blake2b;
use crate::bindings;

/// blake2b_update(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a valid blake2b_ctx, initialized by the caller.  input
/// must be valid for inlen bytes when inlen is non-zero.  A zero inlen is
/// answered without reading input, matching the C early return.
#[no_mangle]
pub unsafe extern "C" fn blake2b_update_rs(
    ctx: *mut bindings::blake2b_ctx,
    input: *const u8,
    inlen: usize,
) {
    if inlen == 0 {
        return;
    }
    // SAFETY: inlen is non-zero, so the caller handed in a buffer of at
    // least inlen bytes at input per the C ABI.
    let input = unsafe { core::slice::from_raw_parts(input, inlen) };
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    blake2b::blake2b_update(ctx, input);
}

/// blake2b_final(), C ABI entry point.
///
/// # Safety
///
/// ctx must point to a valid blake2b_ctx, initialized by the caller.  out
/// must be writable for ctx.outlen bytes; the caller passes the buffer it
/// hashed into, which the C contract sizes by outlen.
#[no_mangle]
pub unsafe extern "C" fn blake2b_final_rs(ctx: *mut bindings::blake2b_ctx, out: *mut u8) {
    // SAFETY: ctx points at the caller-owned context for this operation.
    let ctx = unsafe { &mut *ctx };
    let outlen = ctx.outlen as usize;
    // SAFETY: out holds ctx.outlen writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, outlen) };
    blake2b::blake2b_final(ctx, out);
}
