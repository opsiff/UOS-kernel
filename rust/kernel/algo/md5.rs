// SPDX-License-Identifier: GPL-2.0

//! MD5 and HMAC-MD5, mirror of lib/crypto/md5.c.
//!
//! Counterparts of md5_init(), md5_update(), md5_final() and the one-shot
//! md5() plus the hmac_md5_* family.  lib/crypto/md5.c keeps the C ABI and
//! forwards to the extern "C" facade in `kernel::md5` when CONFIG_RUST is
//! enabled; with CONFIG_RUST=n the original C implementation is used instead,
//! so a kernel without Rust support still links.  The static inline
//! hmac_md5_update() stays in include/crypto/md5.h and simply forwards to
//! md5_update(), which is mirrored here as hmac_md5_update() for Rust
//! callers.
//!
//! # State layout contract
//!
//! The context is struct md5_ctx from include/crypto/md5.h (available as
//! bindings::md5_ctx), allocated and embedded by C callers (the crypto/md5.c
//! shash, dm-crypt, TCP-MD5 and friends).  Rust never allocates it on the C
//! side; it only reads and writes the C caller memory through the raw
//! pointer, so the two sides cannot disagree on layout.
//!
//! # Removal path
//!
//! The C file stays as the carrier of the EXPORT_SYMBOL_GPLs; Rust only
//! emits EXPORT_SYMBOL_RUST_GPL (rust/exports.c), so the exports cannot
//! move.  The C bodies can be reclaimed once the last C callers migrate.

use crate::bindings;

/// MD5_BLOCK_SIZE (include/crypto/md5.h:7).
const MD5_BLOCK_SIZE: usize = 64;
/// MD5_DIGEST_SIZE (include/crypto/md5.h:5).
pub const MD5_DIGEST_SIZE: usize = 16;

// MD5_H0..MD5_H3 (include/crypto/md5.h:12-15), the md5_iv initial state
// (lib/crypto/md5.c:110-112).
const MD5_IV: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

// F1..F4 (lib/crypto/md5.c:113-116).
fn f1(x: u32, y: u32, z: u32) -> u32 {
    z ^ (x & (y ^ z))
}

fn f2(x: u32, y: u32, z: u32) -> u32 {
    f1(z, x, y)
}

fn f3(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}

fn f4(x: u32, y: u32, z: u32) -> u32 {
    y ^ (x | !z)
}

// MD5STEP(f, w, x, y, z, in, s) (lib/crypto/md5.c:118-119): rol32(w + f + in,
// s) + x.  t is the message word plus the step constant, folded in by the
// caller like the C in[k] + 0xd76aa478 arguments.
fn step_f1(w: u32, x: u32, y: u32, z: u32, t: u32, s: u32) -> u32 {
    w.wrapping_add(f1(x, y, z))
        .wrapping_add(t)
        .rotate_left(s)
        .wrapping_add(x)
}

fn step_f2(w: u32, x: u32, y: u32, z: u32, t: u32, s: u32) -> u32 {
    w.wrapping_add(f2(x, y, z))
        .wrapping_add(t)
        .rotate_left(s)
        .wrapping_add(x)
}

fn step_f3(w: u32, x: u32, y: u32, z: u32, t: u32, s: u32) -> u32 {
    w.wrapping_add(f3(x, y, z))
        .wrapping_add(t)
        .rotate_left(s)
        .wrapping_add(x)
}

fn step_f4(w: u32, x: u32, y: u32, z: u32, t: u32, s: u32) -> u32 {
    w.wrapping_add(f4(x, y, z))
        .wrapping_add(t)
        .rotate_left(s)
        .wrapping_add(x)
}

// md5_block (lib/crypto/md5.c:121-207).
fn md5_block(state: &mut bindings::md5_block_state, data: &[u8]) {
    // memcpy(in, data, MD5_BLOCK_SIZE) + le32_to_cpu_array (C :127-128).
    let mut words = [0u32; 16];
    for (i, w) in words.iter_mut().enumerate() {
        let o = 4 * i;
        *w = u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    }

    let mut a = state.h[0];
    let mut b = state.h[1];
    let mut c = state.h[2];
    let mut d = state.h[3];

    // Round 1 (lib/crypto/md5.c:135-150).
    a = step_f1(a, b, c, d, words[0].wrapping_add(0xd76a_a478), 7);
    d = step_f1(d, a, b, c, words[1].wrapping_add(0xe8c7_b756), 12);
    c = step_f1(c, d, a, b, words[2].wrapping_add(0x2420_70db), 17);
    b = step_f1(b, c, d, a, words[3].wrapping_add(0xc1bd_ceee), 22);
    a = step_f1(a, b, c, d, words[4].wrapping_add(0xf57c_0faf), 7);
    d = step_f1(d, a, b, c, words[5].wrapping_add(0x4787_c62a), 12);
    c = step_f1(c, d, a, b, words[6].wrapping_add(0xa830_4613), 17);
    b = step_f1(b, c, d, a, words[7].wrapping_add(0xfd46_9501), 22);
    a = step_f1(a, b, c, d, words[8].wrapping_add(0x6980_98d8), 7);
    d = step_f1(d, a, b, c, words[9].wrapping_add(0x8b44_f7af), 12);
    c = step_f1(c, d, a, b, words[10].wrapping_add(0xffff_5bb1), 17);
    b = step_f1(b, c, d, a, words[11].wrapping_add(0x895c_d7be), 22);
    a = step_f1(a, b, c, d, words[12].wrapping_add(0x6b90_1122), 7);
    d = step_f1(d, a, b, c, words[13].wrapping_add(0xfd98_7193), 12);
    c = step_f1(c, d, a, b, words[14].wrapping_add(0xa679_438e), 17);
    b = step_f1(b, c, d, a, words[15].wrapping_add(0x49b4_0821), 22);

    // Round 2 (lib/crypto/md5.c:152-167).
    a = step_f2(a, b, c, d, words[1].wrapping_add(0xf61e_2562), 5);
    d = step_f2(d, a, b, c, words[6].wrapping_add(0xc040_b340), 9);
    c = step_f2(c, d, a, b, words[11].wrapping_add(0x265e_5a51), 14);
    b = step_f2(b, c, d, a, words[0].wrapping_add(0xe9b6_c7aa), 20);
    a = step_f2(a, b, c, d, words[5].wrapping_add(0xd62f_105d), 5);
    d = step_f2(d, a, b, c, words[10].wrapping_add(0x0244_1453), 9);
    c = step_f2(c, d, a, b, words[15].wrapping_add(0xd8a1_e681), 14);
    b = step_f2(b, c, d, a, words[4].wrapping_add(0xe7d3_fbc8), 20);
    a = step_f2(a, b, c, d, words[9].wrapping_add(0x21e1_cde6), 5);
    d = step_f2(d, a, b, c, words[14].wrapping_add(0xc337_07d6), 9);
    c = step_f2(c, d, a, b, words[3].wrapping_add(0xf4d5_0d87), 14);
    b = step_f2(b, c, d, a, words[8].wrapping_add(0x455a_14ed), 20);
    a = step_f2(a, b, c, d, words[13].wrapping_add(0xa9e3_e905), 5);
    d = step_f2(d, a, b, c, words[2].wrapping_add(0xfcef_a3f8), 9);
    c = step_f2(c, d, a, b, words[7].wrapping_add(0x676f_02d9), 14);
    b = step_f2(b, c, d, a, words[12].wrapping_add(0x8d2a_4c8a), 20);

    // Round 3 (lib/crypto/md5.c:169-184).
    a = step_f3(a, b, c, d, words[5].wrapping_add(0xfffa_3942), 4);
    d = step_f3(d, a, b, c, words[8].wrapping_add(0x8771_f681), 11);
    c = step_f3(c, d, a, b, words[11].wrapping_add(0x6d9d_6122), 16);
    b = step_f3(b, c, d, a, words[14].wrapping_add(0xfde5_380c), 23);
    a = step_f3(a, b, c, d, words[1].wrapping_add(0xa4be_ea44), 4);
    d = step_f3(d, a, b, c, words[4].wrapping_add(0x4bde_cfa9), 11);
    c = step_f3(c, d, a, b, words[7].wrapping_add(0xf6bb_4b60), 16);
    b = step_f3(b, c, d, a, words[10].wrapping_add(0xbebf_bc70), 23);
    a = step_f3(a, b, c, d, words[13].wrapping_add(0x289b_7ec6), 4);
    d = step_f3(d, a, b, c, words[0].wrapping_add(0xeaa1_27fa), 11);
    c = step_f3(c, d, a, b, words[3].wrapping_add(0xd4ef_3085), 16);
    b = step_f3(b, c, d, a, words[6].wrapping_add(0x0488_1d05), 23);
    a = step_f3(a, b, c, d, words[9].wrapping_add(0xd9d4_d039), 4);
    d = step_f3(d, a, b, c, words[12].wrapping_add(0xe6db_99e5), 11);
    c = step_f3(c, d, a, b, words[15].wrapping_add(0x1fa2_7cf8), 16);
    b = step_f3(b, c, d, a, words[2].wrapping_add(0xc4ac_5665), 23);

    // Round 4 (lib/crypto/md5.c:186-201).
    a = step_f4(a, b, c, d, words[0].wrapping_add(0xf429_2244), 6);
    d = step_f4(d, a, b, c, words[7].wrapping_add(0x432a_ff97), 10);
    c = step_f4(c, d, a, b, words[14].wrapping_add(0xab94_23a7), 15);
    b = step_f4(b, c, d, a, words[5].wrapping_add(0xfc93_a039), 21);
    a = step_f4(a, b, c, d, words[12].wrapping_add(0x655b_59c3), 6);
    d = step_f4(d, a, b, c, words[3].wrapping_add(0x8f0c_cc92), 10);
    c = step_f4(c, d, a, b, words[10].wrapping_add(0xffef_f47d), 15);
    b = step_f4(b, c, d, a, words[1].wrapping_add(0x8584_5dd1), 21);
    a = step_f4(a, b, c, d, words[8].wrapping_add(0x6fa8_7e4f), 6);
    d = step_f4(d, a, b, c, words[15].wrapping_add(0xfe2c_e6e0), 10);
    c = step_f4(c, d, a, b, words[6].wrapping_add(0xa301_4314), 15);
    b = step_f4(b, c, d, a, words[13].wrapping_add(0x4e08_11a1), 21);
    a = step_f4(a, b, c, d, words[4].wrapping_add(0xf753_7e82), 6);
    d = step_f4(d, a, b, c, words[11].wrapping_add(0xbd3a_f235), 10);
    c = step_f4(c, d, a, b, words[2].wrapping_add(0x2ad7_d2bb), 15);
    b = step_f4(b, c, d, a, words[9].wrapping_add(0xeb86_d391), 21);

    // state->h[i] += ... (lib/crypto/md5.c:203-206).
    state.h[0] = state.h[0].wrapping_add(a);
    state.h[1] = state.h[1].wrapping_add(b);
    state.h[2] = state.h[2].wrapping_add(c);
    state.h[3] = state.h[3].wrapping_add(d);
}

/// md5_init(), mirrors lib/crypto/md5.c:218-222.
pub fn md5_init(ctx: &mut bindings::md5_ctx) {
    ctx.state.h = MD5_IV;
    ctx.bytecount = 0;
}

/// md5_update(), mirrors lib/crypto/md5.c:225-255.
///
/// data may be empty; a zero length is answered without reading, matching
/// the C early exit.
pub fn md5_update(ctx: &mut bindings::md5_ctx, mut data: &[u8]) {
    let mut partial = (ctx.bytecount % MD5_BLOCK_SIZE as u64) as usize;
    ctx.bytecount = ctx.bytecount.wrapping_add(data.len() as u64);

    if partial + data.len() >= MD5_BLOCK_SIZE {
        if partial != 0 {
            // memcpy(&ctx->buf[partial], data, l) (C :237-239).
            let l = MD5_BLOCK_SIZE - partial;
            ctx.buf[partial..partial + l].copy_from_slice(&data[..l]);
            data = &data[l..];
            md5_block(&mut ctx.state, &ctx.buf);
        }
        let nblocks = data.len() / MD5_BLOCK_SIZE;
        for i in 0..nblocks {
            let o = MD5_BLOCK_SIZE * i;
            md5_block(&mut ctx.state, &data[o..o + MD5_BLOCK_SIZE]);
        }
        data = &data[MD5_BLOCK_SIZE * nblocks..];
        partial = 0;
    }
    if !data.is_empty() {
        ctx.buf[partial..partial + data.len()].copy_from_slice(data);
    }
}

// __md5_final (lib/crypto/md5.c:258-274): padding and the 64-bit bit count
// before the last transform.  out must hold at least MD5_DIGEST_SIZE bytes;
// the private callers pass a digest buffer or hash_ctx.buf.
fn md5_final_inner(ctx: &mut bindings::md5_ctx, out: &mut [u8]) {
    let bitcount = ctx.bytecount.wrapping_mul(8);
    let mut partial = (ctx.bytecount % MD5_BLOCK_SIZE as u64) as usize;

    // ctx->buf[partial++] = 0x80 (C :263).
    ctx.buf[partial] = 0x80;
    partial += 1;
    if partial > MD5_BLOCK_SIZE - 8 {
        // memset + md5_blocks(ctx->buf) (C :264-267).
        ctx.buf[partial..].fill(0);
        md5_block(&mut ctx.state, &ctx.buf);
        partial = 0;
    }
    // memset(&ctx->buf[partial], 0, MD5_BLOCK_SIZE - 8 - partial) plus the
    // little-endian bit count (C :268-270).
    ctx.buf[partial..MD5_BLOCK_SIZE - 8].fill(0);
    ctx.buf[MD5_BLOCK_SIZE - 8..].copy_from_slice(&bitcount.to_le_bytes());
    md5_block(&mut ctx.state, &ctx.buf);

    // cpu_to_le32_array(ctx->state.h) + memcpy(out) (C :272-273).
    for (i, h) in ctx.state.h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&h.to_le_bytes());
    }
}

/// md5_final(), mirrors lib/crypto/md5.c:277-282.
///
/// out must hold at least MD5_DIGEST_SIZE bytes.  The context is zeroized
/// before returning, like the C hmac_md5_zeroize_ctx().
pub fn md5_final(ctx: &mut bindings::md5_ctx, out: &mut [u8]) {
    md5_final_inner(ctx, out);
    zeroize(ctx);
}

/// md5(), mirrors the one-shot lib/crypto/md5.c:284-292.
///
/// out must hold at least MD5_DIGEST_SIZE bytes, of which exactly
/// MD5_DIGEST_SIZE are written.
pub fn md5(data: &[u8], out: &mut [u8]) {
    let mut ctx = core::mem::MaybeUninit::<bindings::md5_ctx>::zeroed();
    // SAFETY: a zeroed md5_ctx is valid plain data; md5_init writes every
    // field the compression reads.
    let ctx = unsafe { &mut *ctx.as_mut_ptr() };
    md5_init(ctx);
    md5_update(ctx, data);
    md5_final(ctx, out);
}

// __hmac_md5_preparekey (lib/crypto/md5.c:294-320): derive the key block and
// hash the ipad and opad blocks into the two half states.
fn hmac_md5_preparekey_inner(
    istate: &mut bindings::md5_block_state,
    ostate: &mut bindings::md5_block_state,
    raw_key: &[u8],
) {
    // union derived_key = { 0 } (C :299-301).
    let mut derived_key = [0u8; MD5_BLOCK_SIZE];
    if raw_key.len() > MD5_BLOCK_SIZE {
        // md5(raw_key, raw_key_len, derived_key.b) (C :304).
        md5(raw_key, &mut derived_key);
    } else {
        derived_key[..raw_key.len()].copy_from_slice(raw_key);
    }

    // w[i] ^= REPEAT_BYTE(HMAC_IPAD_VALUE) (C :308-310,
    // include/crypto/hmac.h:5).
    for b in derived_key.iter_mut() {
        *b ^= 0x36;
    }
    *istate = bindings::md5_block_state { h: MD5_IV };
    md5_block(istate, &derived_key);

    // w[i] ^= REPEAT_BYTE(HMAC_OPAD_VALUE ^ HMAC_IPAD_VALUE) (C :313-316,
    // include/crypto/hmac.h:6).
    for b in derived_key.iter_mut() {
        *b ^= 0x5c ^ 0x36;
    }
    *ostate = bindings::md5_block_state { h: MD5_IV };
    md5_block(ostate, &derived_key);

    // memzero_explicit(&derived_key) (C :319).
    for b in derived_key.iter_mut() {
        // SAFETY: b points into the live derived_key local.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}

/// hmac_md5_preparekey(), mirrors lib/crypto/md5.c:322-327.
pub fn hmac_md5_preparekey(key: &mut bindings::hmac_md5_key, raw_key: &[u8]) {
    hmac_md5_preparekey_inner(&mut key.istate, &mut key.ostate, raw_key);
}

/// hmac_md5_init(), mirrors lib/crypto/md5.c:329-335.
pub fn hmac_md5_init(ctx: &mut bindings::hmac_md5_ctx, key: &bindings::hmac_md5_key) {
    ctx.hash_ctx.state.h = key.istate.h;
    ctx.hash_ctx.bytecount = MD5_BLOCK_SIZE as u64;
    ctx.ostate.h = key.ostate.h;
}

/// hmac_md5_init_usingrawkey(), mirrors lib/crypto/md5.c:337-344.
pub fn hmac_md5_init_usingrawkey(ctx: &mut bindings::hmac_md5_ctx, raw_key: &[u8]) {
    hmac_md5_preparekey_inner(&mut ctx.hash_ctx.state, &mut ctx.ostate, raw_key);
    ctx.hash_ctx.bytecount = MD5_BLOCK_SIZE as u64;
}

/// hmac_md5_update(), mirrors the static inline include/crypto/md5.h:152-156.
///
/// data may be empty; a zero length is answered without reading, matching
/// md5_update().
pub fn hmac_md5_update(ctx: &mut bindings::hmac_md5_ctx, data: &[u8]) {
    md5_update(&mut ctx.hash_ctx, data);
}

/// hmac_md5_final(), mirrors lib/crypto/md5.c:346-363.
///
/// out must hold at least MD5_DIGEST_SIZE bytes.  The context is zeroized
/// before returning, like the C memzero_explicit().
pub fn hmac_md5_final(ctx: &mut bindings::hmac_md5_ctx, out: &mut [u8]) {
    // __md5_final(&ctx->hash_ctx, ctx->hash_ctx.buf) (C :350): the inner
    // digest lands in hash_ctx.buf[0..MD5_DIGEST_SIZE].
    let mut inner = [0u8; MD5_DIGEST_SIZE];
    md5_final_inner(&mut ctx.hash_ctx, &mut inner);
    ctx.hash_ctx.buf[..MD5_DIGEST_SIZE].copy_from_slice(&inner);

    // The outer hash input: zero run, 0x80 marker and the (block + digest)
    // bit count (C :351-355).
    ctx.hash_ctx.buf[MD5_DIGEST_SIZE..].fill(0);
    ctx.hash_ctx.buf[MD5_DIGEST_SIZE] = 0x80;
    ctx.hash_ctx.buf[MD5_BLOCK_SIZE - 8..].copy_from_slice(
        &(8u64.wrapping_mul((MD5_BLOCK_SIZE + MD5_DIGEST_SIZE) as u64)).to_le_bytes(),
    );

    // md5_blocks(&ctx->ostate, ctx->hash_ctx.buf, 1) + cpu_to_le32_array +
    // memcpy(out) (C :357-359).
    md5_block(&mut ctx.ostate, &ctx.hash_ctx.buf);
    for (i, h) in ctx.ostate.h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&h.to_le_bytes());
    }

    zeroize(ctx);
}

/// hmac_md5(), mirrors the one-shot lib/crypto/md5.c:365-374.
///
/// out must hold at least MD5_DIGEST_SIZE bytes, of which exactly
/// MD5_DIGEST_SIZE are written.
pub fn hmac_md5(key: &bindings::hmac_md5_key, data: &[u8], out: &mut [u8]) {
    let mut ctx = core::mem::MaybeUninit::<bindings::hmac_md5_ctx>::zeroed();
    // SAFETY: a zeroed hmac_md5_ctx is valid plain data; hmac_md5_init
    // writes every field.
    let ctx = unsafe { &mut *ctx.as_mut_ptr() };
    hmac_md5_init(ctx, key);
    hmac_md5_update(ctx, data);
    hmac_md5_final(ctx, out);
}

/// hmac_md5_usingrawkey(), mirrors the one-shot lib/crypto/md5.c:376-385.
///
/// out must hold at least MD5_DIGEST_SIZE bytes, of which exactly
/// MD5_DIGEST_SIZE are written.
pub fn hmac_md5_usingrawkey(raw_key: &[u8], data: &[u8], out: &mut [u8]) {
    let mut ctx = core::mem::MaybeUninit::<bindings::hmac_md5_ctx>::zeroed();
    // SAFETY: a zeroed hmac_md5_ctx is valid plain data;
    // hmac_md5_init_usingrawkey writes every field.
    let ctx = unsafe { &mut *ctx.as_mut_ptr() };
    hmac_md5_init_usingrawkey(ctx, raw_key);
    hmac_md5_update(ctx, data);
    hmac_md5_final(ctx, out);
}

// memzero_explicit() helper for the two final paths: volatile writes keep
// the zeroization observable, mirroring the C barrier semantics.
fn zeroize<T>(value: &mut T) {
    let bytes = unsafe {
        core::slice::from_raw_parts_mut((value as *mut T).cast::<u8>(), core::mem::size_of::<T>())
    };
    for b in bytes {
        // SAFETY: bytes covers the live value owned by the caller.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}
