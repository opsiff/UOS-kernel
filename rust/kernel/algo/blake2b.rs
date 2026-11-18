// SPDX-License-Identifier: GPL-2.0

//! BLAKE2b, mirror of lib/crypto/blake2b.c.
//!
//! Counterparts of blake2b_init(), blake2b_init_key(), blake2b_update() and
//! blake2b_final() plus the one-shot blake2b().  blake2b_update and
//! blake2b_final are exported with plain EXPORT_SYMBOL (non-GPL), so
//! lib/crypto/blake2b.c keeps the ABI and forwards to the extern "C" facade
//! in kernel::blake2b when CONFIG_RUST is enabled; with CONFIG_RUST=n the
//! original C implementation is used instead, so a kernel without Rust
//! support still links.  The initialization functions and the one-shot are
//! static inline in include/crypto/blake2b.h and stay there; this module
//! mirrors their semantics for the Rust shash module.
//!
//! # State layout contract
//!
//! The context is struct blake2b_ctx from include/crypto/blake2b.h
//! (available as bindings::blake2b_ctx), allocated and embedded by C
//! callers (fs/btrfs, the shash desc ctx).  Rust never allocates it; it
//! only reads and writes the C caller memory through the raw pointer, so
//! the two sides cannot disagree on layout.
//!
//! # Removal path
//!
//! The C file stays as the carrier of the two EXPORT_SYMBOLs; Rust only
//! emits EXPORT_SYMBOL_GPL (EXPORT_SYMBOL_RUST_GPL in rust/exports.c),
//! so the exports cannot move.  The C bodies can be reclaimed once the last
//! C callers migrate.

use crate::bindings;
use core::ffi::c_uint;

/// BLAKE2B_BLOCK_SIZE (include/crypto/blake2b.h).
const BLAKE2B_BLOCK_SIZE: usize = 128;
/// BLAKE2B_HASH_SIZE (include/crypto/blake2b.h).
const BLAKE2B_HASH_SIZE: usize = 64;
// blake2b_sigma (lib/crypto/blake2b.c:20-33).
const SIGMA: [[u8; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

// enum blake2b_iv (include/crypto/blake2b.h).
const IV0: u64 = 0x6A09E667F3BCC908;
const IV1: u64 = 0xBB67AE8584CAA73B;
const IV2: u64 = 0x3C6EF372FE94F82B;
const IV3: u64 = 0xA54FF53A5F1D36F1;
const IV4: u64 = 0x510E527FADE682D1;
const IV5: u64 = 0x9B05688C2B3E6C1F;
const IV6: u64 = 0x1F83D9ABFB41BD6B;
const IV7: u64 = 0x5BE0CD19137E2179;

const IV: [u64; 8] = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7];

// blake2b_increment_counter (lib/crypto/blake2b.c:35-39).
fn increment_counter(ctx: &mut bindings::blake2b_ctx, inc: u32) {
    let inc = u64::from(inc);
    ctx.t[0] = ctx.t[0].wrapping_add(inc);
    let wrapped = (ctx.t[0] < inc) as u64;
    ctx.t[1] = ctx.t[1].wrapping_add(wrapped);
}

// G(r, i, a, b, c, d) (lib/crypto/blake2b.c:66-75), ror64 as rotate_right.
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b].wrapping_add(x));
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b].wrapping_add(y));
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

// blake2b_compress_generic (lib/crypto/blake2b.c:41-104).  The C version
// unrolls the 12 rounds on 64-bit kernels only as an optimization; the loop
// form below has identical semantics and the constant SIGMA table lets the
// compiler constant-fold and unroll it.
fn compress(ctx: &mut bindings::blake2b_ctx, data: &[u8], nblocks: usize, inc: u32) {
    let mut m = [0u64; 16];
    let mut v = [0u64; 16];
    let mut offset = 0;
    let mut left = nblocks;

    while left > 0 {
        increment_counter(ctx, inc);
        // memcpy(m, data, BLAKE2B_BLOCK_SIZE) + le64_to_cpu_array (C :54-55).
        for (i, w) in m.iter_mut().enumerate() {
            let o = offset + 8 * i;
            *w = u64::from_le_bytes([
                data[o],
                data[o + 1],
                data[o + 2],
                data[o + 3],
                data[o + 4],
                data[o + 5],
                data[o + 6],
                data[o + 7],
            ]);
        }
        offset += BLAKE2B_BLOCK_SIZE;
        // memcpy(v, ctx->h, 64) and the IV / counter / flag lanes (C :56-64).
        v[..8].copy_from_slice(&ctx.h);
        v[8] = IV[0];
        v[9] = IV[1];
        v[10] = IV[2];
        v[11] = IV[3];
        v[12] = IV[4] ^ ctx.t[0];
        v[13] = IV[5] ^ ctx.t[1];
        v[14] = IV[6] ^ ctx.f[0];
        v[15] = IV[7] ^ ctx.f[1];
        // for (int r = 0; r < 12; r++) G(...) (C :86-95).
        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0] as usize], m[s[1] as usize]);
            g(&mut v, 1, 5, 9, 13, m[s[2] as usize], m[s[3] as usize]);
            g(&mut v, 2, 6, 10, 14, m[s[4] as usize], m[s[5] as usize]);
            g(&mut v, 3, 7, 11, 15, m[s[6] as usize], m[s[7] as usize]);
            g(&mut v, 0, 5, 10, 15, m[s[8] as usize], m[s[9] as usize]);
            g(&mut v, 1, 6, 11, 12, m[s[10] as usize], m[s[11] as usize]);
            g(&mut v, 2, 7, 8, 13, m[s[12] as usize], m[s[13] as usize]);
            g(&mut v, 3, 4, 9, 14, m[s[14] as usize], m[s[15] as usize]);
        }
        // ctx->h[i] ^= v[i] ^ v[i + 8] (C :98-99).
        for i in 0..8 {
            ctx.h[i] ^= v[i] ^ v[i + 8];
        }
        left -= 1;
    }
}

// __blake2b_init (include/crypto/blake2b.h:60-81).
fn init(ctx: &mut bindings::blake2b_ctx, outlen: usize, key: &[u8]) {
    ctx.h[0] = IV[0] ^ (0x0101_0000 | (key.len() as u64) << 8 | outlen as u64);
    ctx.h[1..].copy_from_slice(&IV[1..]);
    ctx.t = [0, 0];
    ctx.f = [0, 0];
    ctx.buflen = 0;
    ctx.outlen = outlen as c_uint;
    if !key.is_empty() {
        ctx.buf[..key.len()].copy_from_slice(key);
        ctx.buf[key.len()..].fill(0);
        ctx.buflen = BLAKE2B_BLOCK_SIZE as c_uint;
    }
}

/// blake2b_init(), mirrors include/crypto/blake2b.h (unkeyed).
pub fn blake2b_init(ctx: &mut bindings::blake2b_ctx, outlen: usize) {
    init(ctx, outlen, &[]);
}

/// blake2b_init_key(), mirrors include/crypto/blake2b.h (keyed).
///
/// The C inline also carries a DEBUG-only WARN_ON on the argument ranges;
/// kernel callers only ever pass valid arguments, so it is not mirrored here.
pub fn blake2b_init_key(ctx: &mut bindings::blake2b_ctx, outlen: usize, key: &[u8]) {
    init(ctx, outlen, key);
}

/// blake2b_update(), mirrors lib/crypto/blake2b.c:117-140.
pub fn blake2b_update(ctx: &mut bindings::blake2b_ctx, mut input: &[u8]) {
    if input.is_empty() {
        // unlikely(!inlen) return (C :121-122).
        return;
    }
    let fill = BLAKE2B_BLOCK_SIZE - ctx.buflen as usize;
    if input.len() > fill {
        // memcpy(ctx->buf + ctx->buflen, in, fill) (C :124).
        ctx.buf[ctx.buflen as usize..].copy_from_slice(&input[..fill]);
        let mut block = [0u8; BLAKE2B_BLOCK_SIZE];
        block.copy_from_slice(&ctx.buf);
        compress(ctx, &block, 1, BLAKE2B_BLOCK_SIZE as u32);
        ctx.buflen = 0;
        input = &input[fill..];
    }
    if input.len() > BLAKE2B_BLOCK_SIZE {
        // DIV_ROUND_UP(inlen, BLAKE2B_BLOCK_SIZE) (C :131).
        let nblocks = input.len().div_ceil(BLAKE2B_BLOCK_SIZE);
        compress(ctx, input, nblocks - 1, BLAKE2B_BLOCK_SIZE as u32);
        input = &input[BLAKE2B_BLOCK_SIZE * (nblocks - 1)..];
    }
    // memcpy(ctx->buf + ctx->buflen, in, inlen) (C :137).
    ctx.buf[ctx.buflen as usize..ctx.buflen as usize + input.len()].copy_from_slice(input);
    ctx.buflen += input.len() as c_uint;
}

/// blake2b_final(), mirrors lib/crypto/blake2b.c:142-152.
///
/// out must hold at least ctx.outlen bytes, the caller contract.
/// The context is zeroized before returning, like the C blake2b_zeroize_ctx().
pub fn blake2b_final(ctx: &mut bindings::blake2b_ctx, out: &mut [u8]) {
    // blake2b_set_lastblock: ctx->f[0] = -1 (C :112-115).
    ctx.f[0] = u64::MAX;
    // Padding (C :146-147).
    ctx.buf[ctx.buflen as usize..].fill(0);
    let mut block = [0u8; BLAKE2B_BLOCK_SIZE];
    block.copy_from_slice(&ctx.buf);
    compress(ctx, &block, 1, ctx.buflen);
    let outlen = ctx.outlen as usize;
    // cpu_to_le64_array(ctx->h, 8) + memcpy(out, ctx->h, ctx->outlen)
    // (C :149-150).
    let mut le = [0u8; BLAKE2B_HASH_SIZE];
    for (i, w) in ctx.h.iter().enumerate() {
        le[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
    out[..outlen].copy_from_slice(&le[..outlen]);
    // blake2b_zeroize_ctx(ctx) (C :151).  Volatile writes keep
    // the zeroization observable, mirroring the C barrier semantics.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(
            (ctx as *mut bindings::blake2b_ctx).cast::<u8>(),
            core::mem::size_of::<bindings::blake2b_ctx>(),
        )
    };
    for b in bytes {
        // SAFETY: bytes covers the live ctx allocation owned by the caller.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}

/// blake2b(), mirrors the one-shot in include/crypto/blake2b.h.
///
/// key may be empty for an unkeyed hash.  outlen is the digest length in
/// bytes (at most BLAKE2B_HASH_SIZE) and out must hold at least outlen
/// bytes, of which exactly outlen are written, matching the C
/// blake2b(..., out, outlen) contract.
pub fn blake2b(key: &[u8], input: &[u8], outlen: usize, out: &mut [u8]) {
    let mut ctx = core::mem::MaybeUninit::<bindings::blake2b_ctx>::zeroed();
    // SAFETY: a zeroed blake2b_ctx is valid plain data; init writes every field.
    let ctx = unsafe { &mut *ctx.as_mut_ptr() };
    init(ctx, outlen, key);
    blake2b_update(ctx, input);
    blake2b_final(ctx, out);
}
