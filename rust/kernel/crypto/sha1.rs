// SPDX-License-Identifier: GPL-2.0

//! SHA-1 and HMAC-SHA1 shash module crate for RFC-004.  Registers the "sha1"
//! and "hmac(sha1)" shashes (drivers "sha1-lib" and "hmac-sha1-lib"),
//! mirroring crypto/sha1.c (crypto_sha1_* at :73-116, crypto_hmac_sha1_* at
//! :122-178, algs[] at :181-221, MODULE_ALIAS_CRYPTO at :237-240), the
//! RUST=n fallback.
//!
//! The SHA-1 core is bundled inline (strategy B, the wp512 shape): the Rust
//! implementation mirrors lib/crypto/sha1.c (sha1_block_generic at :75-128,
//! sha1_init at :134-139, sha1_update at :141-172, __sha1_final at
//! :174-187, __hmac_sha1_preparekey at :210-236) instead of calling the C
//! library, so the RUST=y shash path runs no C logic.  The C
//! lib/crypto/sha1.c stays in both states as the wide EXPORT_SYMBOL_GPL
//! surface for the xfrm hmac(sha1), file system and driver consumers, and
//! keeps its own state layouts via include/crypto/sha1.h, the same header
//! bindgen generates the bindings from, so the two sides cannot disagree.

use kernel::{bindings, prelude::*};

// SHA1_DIGEST_SIZE and SHA1_BLOCK_SIZE (include/crypto/sha1.h:13-14).
const SHA1_DIGEST_SIZE: usize = 20;
const SHA1_BLOCK_SIZE: usize = 64;
// SHA1_SHASH_STATE_SIZE (crypto/sha1.c:22): the whole ctx plus the partial
// byte, what export/import serialize.
const SHA1_SHASH_STATE_SIZE: usize = core::mem::size_of::<bindings::sha1_ctx>() + 1;

// The static layout assertions at crypto/sha1.c:23-26: the shash state
// format equals the library SHA context layout, so the export/import byte
// format is the one every legacy driver understands.
const _: () = assert!(
    core::mem::size_of::<bindings::sha1_ctx>() == core::mem::size_of::<bindings::sha1_state>()
);
const _: () = assert!(
    core::mem::offset_of!(bindings::sha1_ctx, state)
        == core::mem::offset_of!(bindings::sha1_state, state)
);
const _: () = assert!(
    core::mem::offset_of!(bindings::sha1_ctx, bytecount)
        == core::mem::offset_of!(bindings::sha1_state, count)
);
const _: () = assert!(
    core::mem::offset_of!(bindings::sha1_ctx, buf)
        == core::mem::offset_of!(bindings::sha1_state, buffer)
);

// SHA1_H0..SHA1_H4 (include/crypto/sha1.h:16-20), the sha1_iv initial state
// (lib/crypto/sha1.c:17-19).
const SHA1_IV: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

// HMAC_IPAD_VALUE and HMAC_OPAD_VALUE (include/crypto/hmac.h:5-6).
const HMAC_IPAD_VALUE: u8 = 0x36;
const HMAC_OPAD_VALUE: u8 = 0x5c;

module! {
    type: Sha1Shash,
    name: "sha1_shash",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for SHA-1 and HMAC-SHA1 (Rust)",
    license: "GPL",
    alias: [
        "sha1",
        "crypto-sha1",
        "sha1-lib",
        "crypto-sha1-lib",
        "hmac(sha1)",
        "crypto-hmac(sha1)",
        "hmac-sha1-lib",
        "crypto-hmac-sha1-lib",
    ],
}

// sha1_block_generic (lib/crypto/sha1.c:75-128): the 80-round transform on
// one block.  data holds exactly SHA1_BLOCK_SIZE bytes.  W(t) is the 16-word
// workspace (lib/crypto/sha1.c:67), SHA_SRC the big-endian block read
// (lib/crypto/sha1.c:69) and SHA_MIX the rotating xor fold
// (lib/crypto/sha1.c:70), both get_unaligned_be32/cpu_to_be64 free by
// parsing with u32::from_be_bytes.
fn sha1_block(state: &mut bindings::sha1_block_state, data: &[u8]) {
    let mut w = [0u32; 16];
    let mut a = state.h[0];
    let mut b = state.h[1];
    let mut c = state.h[2];
    let mut d = state.h[3];
    let mut e = state.h[4];

    for t in 0..80usize {
        // SHA_SRC for t < 16, SHA_MIX afterwards (lib/crypto/sha1.c:69-70).
        let src = if t < 16 {
            let o = 4 * t;
            let v = u32::from_be_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
            w[t] = v;
            v
        } else {
            let v =
                (w[(t + 13) & 15] ^ w[(t + 8) & 15] ^ w[(t + 2) & 15] ^ w[t & 15]).rotate_left(1);
            w[t & 15] = v;
            v
        };
        // The T_0_15..T_60_79 f and constant selection
        // (lib/crypto/sha1.c:73-77).
        let (f, k) = match t {
            0..=19 => (((c ^ d) & b) ^ d, 0x5a82_7999),
            20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
            // The two terms are disjoint, so the C + equals a bitwise or.
            40..=59 => ((b & c).wrapping_add(d & (b ^ c)), 0x8f1b_bcdc),
            _ => (b ^ c ^ d, 0xca62_c1d6),
        };
        // SHA_ROUND (lib/crypto/sha1.c:59-66).
        e = e
            .wrapping_add(src)
            .wrapping_add(a.rotate_left(5))
            .wrapping_add(f)
            .wrapping_add(k);
        b = b.rotate_right(2);
        let tmp = e;
        e = d;
        d = c;
        c = b;
        b = a;
        a = tmp;
    }

    // state->h[i] += ... (lib/crypto/sha1.c:122-126).
    state.h[0] = state.h[0].wrapping_add(a);
    state.h[1] = state.h[1].wrapping_add(b);
    state.h[2] = state.h[2].wrapping_add(c);
    state.h[3] = state.h[3].wrapping_add(d);
    state.h[4] = state.h[4].wrapping_add(e);

    // memzero_explicit(workspace, sizeof(workspace)) (lib/crypto/sha1.c
    // :125): the W schedule can hold key-derived words (the ipad and opad
    // blocks fed by preparekey), so wipe it like the C.  sha1_block runs
    // once per block with a fresh local, which matches the per-batch wipe
    // frequency of the C sha1_blocks.
    zeroize(&mut w);
}

// sha1_init(), mirrors lib/crypto/sha1.c:134-139.
fn sha1_init(ctx: &mut bindings::sha1_ctx) {
    ctx.state.h = SHA1_IV;
    ctx.bytecount = 0;
}

// sha1_update(), mirrors lib/crypto/sha1.c:141-172.
//
// data may be empty; a zero length is answered without reading, matching
// the C early exit.
fn sha1_update(ctx: &mut bindings::sha1_ctx, mut data: &[u8]) {
    let mut partial = (ctx.bytecount % SHA1_BLOCK_SIZE as u64) as usize;
    ctx.bytecount = ctx.bytecount.wrapping_add(data.len() as u64);

    if partial + data.len() >= SHA1_BLOCK_SIZE {
        if partial != 0 {
            // memcpy(&ctx->buf[partial], data, l) (C :152-154).
            let l = SHA1_BLOCK_SIZE - partial;
            ctx.buf[partial..partial + l].copy_from_slice(&data[..l]);
            data = &data[l..];
            sha1_block(&mut ctx.state, &ctx.buf);
        }
        let nblocks = data.len() / SHA1_BLOCK_SIZE;
        for i in 0..nblocks {
            let o = SHA1_BLOCK_SIZE * i;
            sha1_block(&mut ctx.state, &data[o..o + SHA1_BLOCK_SIZE]);
        }
        data = &data[SHA1_BLOCK_SIZE * nblocks..];
        partial = 0;
    }
    if !data.is_empty() {
        ctx.buf[partial..partial + data.len()].copy_from_slice(data);
    }
}

// __sha1_final (lib/crypto/sha1.c:174-187): the 0x80 marker, zero run and
// the 64-bit big-endian bit count before the last transform.  out must hold
// at least SHA1_DIGEST_SIZE bytes; the private callers pass a digest buffer
// or sha_ctx.buf.
fn sha1_final_inner(ctx: &mut bindings::sha1_ctx, out: &mut [u8]) {
    let bitcount = ctx.bytecount.wrapping_mul(8);
    let mut partial = (ctx.bytecount % SHA1_BLOCK_SIZE as u64) as usize;

    // ctx->buf[partial++] = 0x80 (C :178).
    ctx.buf[partial] = 0x80;
    partial += 1;
    if partial > SHA1_BLOCK_SIZE - 8 {
        // memset + sha1_blocks(ctx->buf) (C :179-182).
        ctx.buf[partial..].fill(0);
        sha1_block(&mut ctx.state, &ctx.buf);
        partial = 0;
    }
    // memset(&ctx->buf[partial], 0, SHA1_BLOCK_SIZE - 8 - partial) plus the
    // big-endian bit count (C :184-185).
    ctx.buf[partial..SHA1_BLOCK_SIZE - 8].fill(0);
    ctx.buf[SHA1_BLOCK_SIZE - 8..].copy_from_slice(&bitcount.to_be_bytes());
    sha1_block(&mut ctx.state, &ctx.buf);

    // put_unaligned_be32(ctx->state.h[i / 4], out + i) (C :187-188).
    for (i, h) in ctx.state.h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&h.to_be_bytes());
    }
}

// sha1_final(), mirrors lib/crypto/sha1.c:193-198.
//
// out must hold at least SHA1_DIGEST_SIZE bytes.  The context is zeroized
// before returning, like the C memzero_explicit().
fn sha1_final(ctx: &mut bindings::sha1_ctx, out: &mut [u8]) {
    sha1_final_inner(ctx, out);
    zeroize(ctx);
}

// sha1(), mirrors the one-shot lib/crypto/sha1.c:200-208.
//
// out must hold at least SHA1_DIGEST_SIZE bytes, of which exactly
// SHA1_DIGEST_SIZE are written.
fn sha1(data: &[u8], out: &mut [u8]) {
    let mut ctx = core::mem::MaybeUninit::<bindings::sha1_ctx>::zeroed();
    // SAFETY: a zeroed sha1_ctx is valid plain data; sha1_init writes every
    // field the compression reads.
    let ctx = unsafe { &mut *ctx.as_mut_ptr() };
    sha1_init(ctx);
    sha1_update(ctx, data);
    sha1_final(ctx, out);
}

// __hmac_sha1_preparekey (lib/crypto/sha1.c:210-236): derive the key block
// and hash the ipad and opad blocks into the two half states.
fn hmac_sha1_preparekey_inner(
    istate: &mut bindings::sha1_block_state,
    ostate: &mut bindings::sha1_block_state,
    raw_key: &[u8],
) {
    // union derived_key = { 0 } (C :214-217).
    let mut derived_key = [0u8; SHA1_BLOCK_SIZE];
    if raw_key.len() > SHA1_BLOCK_SIZE {
        // sha1(raw_key, raw_key_len, derived_key.b) (C :219).
        sha1(raw_key, &mut derived_key);
    } else {
        derived_key[..raw_key.len()].copy_from_slice(raw_key);
    }

    // w[i] ^= REPEAT_BYTE(HMAC_IPAD_VALUE) (C :224-225).
    for b in derived_key.iter_mut() {
        *b ^= HMAC_IPAD_VALUE;
    }
    *istate = bindings::sha1_block_state { h: SHA1_IV };
    sha1_block(istate, &derived_key);

    // w[i] ^= REPEAT_BYTE(HMAC_OPAD_VALUE ^ HMAC_IPAD_VALUE) (C :229-230).
    for b in derived_key.iter_mut() {
        *b ^= HMAC_OPAD_VALUE ^ HMAC_IPAD_VALUE;
    }
    *ostate = bindings::sha1_block_state { h: SHA1_IV };
    sha1_block(ostate, &derived_key);

    // memzero_explicit(&derived_key) (C :235).
    for b in derived_key.iter_mut() {
        // SAFETY: b points into the live derived_key local.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}

// hmac_sha1_preparekey(), mirrors lib/crypto/sha1.c:238-244.
fn hmac_sha1_preparekey(key: &mut bindings::hmac_sha1_key, raw_key: &[u8]) {
    hmac_sha1_preparekey_inner(&mut key.istate, &mut key.ostate, raw_key);
}

// hmac_sha1_init(), mirrors lib/crypto/sha1.c:246-252.
fn hmac_sha1_init(ctx: &mut bindings::hmac_sha1_ctx, key: &bindings::hmac_sha1_key) {
    ctx.sha_ctx.state.h = key.istate.h;
    ctx.sha_ctx.bytecount = SHA1_BLOCK_SIZE as u64;
    ctx.ostate.h = key.ostate.h;
}

// hmac_sha1_update(), mirrors the static inline include/crypto/sha1.h:176-183.
//
// data may be empty; a zero length is answered without reading, matching
// sha1_update().
fn hmac_sha1_update(ctx: &mut bindings::hmac_sha1_ctx, data: &[u8]) {
    sha1_update(&mut ctx.sha_ctx, data);
}

// hmac_sha1_final(), mirrors lib/crypto/sha1.c:263-280.
//
// out must hold at least SHA1_DIGEST_SIZE bytes.  The context is zeroized
// before returning, like the C memzero_explicit().
fn hmac_sha1_final(ctx: &mut bindings::hmac_sha1_ctx, out: &mut [u8]) {
    // __sha1_final(&ctx->sha_ctx, ctx->sha_ctx.buf) (C :266): the inner
    // digest lands in sha_ctx.buf[0..SHA1_DIGEST_SIZE].
    let mut inner = [0u8; SHA1_DIGEST_SIZE];
    sha1_final_inner(&mut ctx.sha_ctx, &mut inner);
    ctx.sha_ctx.buf[..SHA1_DIGEST_SIZE].copy_from_slice(&inner);
    // The C writes the inner digest straight into sha_ctx.buf, so
    // hmac_sha1_zeroize_ctx (C :278) wipes it with the ctx; the Rust
    // stack copy is wiped here instead.
    zeroize(&mut inner);

    // The outer hash input: zero run, 0x80 marker and the (block + digest)
    // bit count (C :267-271).
    ctx.sha_ctx.buf[SHA1_DIGEST_SIZE..].fill(0);
    ctx.sha_ctx.buf[SHA1_DIGEST_SIZE] = 0x80;
    ctx.sha_ctx.buf[SHA1_BLOCK_SIZE - 4..].copy_from_slice(
        &(8u32.wrapping_mul((SHA1_BLOCK_SIZE + SHA1_DIGEST_SIZE) as u32)).to_be_bytes(),
    );

    // sha1_blocks(&ctx->ostate, ctx->sha_ctx.buf, 1) + put_unaligned_be32
    // (C :273-276).
    sha1_block(&mut ctx.ostate, &ctx.sha_ctx.buf);
    for (i, h) in ctx.ostate.h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&h.to_be_bytes());
    }

    zeroize(ctx);
}

// hmac_sha1(), mirrors the one-shot lib/crypto/sha1.c:282-291.
//
// out must hold at least SHA1_DIGEST_SIZE bytes, of which exactly
// SHA1_DIGEST_SIZE are written.
fn hmac_sha1(key: &bindings::hmac_sha1_key, data: &[u8], out: &mut [u8]) {
    let mut ctx = core::mem::MaybeUninit::<bindings::hmac_sha1_ctx>::zeroed();
    // SAFETY: a zeroed hmac_sha1_ctx is valid plain data; hmac_sha1_init
    // writes every field.
    let ctx = unsafe { &mut *ctx.as_mut_ptr() };
    hmac_sha1_init(ctx, key);
    hmac_sha1_update(ctx, data);
    hmac_sha1_final(ctx, out);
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

// __crypto_sha1_export (crypto/sha1.c:28-40): the shash state format is the
// ctx with a block-aligned bytecount plus the partial byte appended.
unsafe fn export_ctx(ctx: &bindings::sha1_ctx, out: *mut core::ffi::c_void) -> c_int {
    let dst = out.cast::<u8>();
    let size = core::mem::size_of::<bindings::sha1_ctx>();
    let partial = (ctx.bytecount % SHA1_BLOCK_SIZE as u64) as u8;
    // SAFETY: dst holds statesize (size + 1) writable bytes per the C ABI;
    // the copy reads exactly size bytes from ctx.
    unsafe {
        core::ptr::copy_nonoverlapping((ctx as *const bindings::sha1_ctx).cast::<u8>(), dst, size);
        // ctx.bytecount -= partial before the copy (C :33-34): patch the
        // field in place.  The crypto core hands out through untyped
        // buffers with no alignment promise (it can sit in a u8 array), so
        // the write must not assume 8-byte alignment, unlike the C memcpy.
        dst.add(core::mem::offset_of!(bindings::sha1_ctx, bytecount))
            .cast::<u64>()
            .write_unaligned(ctx.bytecount.wrapping_sub(u64::from(partial)));
        dst.add(size).write(partial);
    }
    0
}

// __crypto_sha1_import (crypto/sha1.c:42-50).
unsafe fn import_ctx(ctx: *mut bindings::sha1_ctx, in_: *const core::ffi::c_void) -> c_int {
    let src = in_.cast::<u8>();
    let dst = ctx.cast::<u8>();
    let size = core::mem::size_of::<bindings::sha1_ctx>();
    // SAFETY: src holds statesize readable bytes and dst the desc ctx
    // writable bytes per the C ABI.
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, size);
        // ctx->bytecount += *p (C :47).
        (*ctx).bytecount = (*ctx).bytecount.wrapping_add(u64::from(*src.add(size)));
    }
    0
}

// __crypto_sha1_export_core (crypto/sha1.c:52-55): only the state and the
// bytecount, up to offsetof(struct sha1_ctx, buf).
unsafe fn export_core(ctx: &bindings::sha1_ctx, out: *mut core::ffi::c_void) -> c_int {
    let size = core::mem::offset_of!(bindings::sha1_ctx, buf);
    // SAFETY: out holds at least size writable bytes per the C ABI; the
    // copy reads exactly size bytes from ctx.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (ctx as *const bindings::sha1_ctx).cast::<u8>(),
            out.cast::<u8>(),
            size,
        );
    }
    0
}

// __crypto_sha1_import_core (crypto/sha1.c:58-64).
unsafe fn import_core(ctx: *mut bindings::sha1_ctx, in_: *const core::ffi::c_void) -> c_int {
    let size = core::mem::offset_of!(bindings::sha1_ctx, buf);
    // SAFETY: in_ holds size readable bytes and ctx the desc ctx writable
    // bytes per the C ABI.
    unsafe {
        core::ptr::copy_nonoverlapping(in_.cast::<u8>(), ctx.cast::<u8>(), size);
    }
    0
}

// crypto_sha1_init (crypto/sha1.c:73-77).
unsafe extern "C" fn crypto_sha1_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha1_ctx>();
    // SAFETY: the ctx memory is valid for a full sha1_ctx.
    sha1_init(unsafe { &mut *ctx });
    0
}

// crypto_sha1_update (crypto/sha1.c:79-84).
unsafe extern "C" fn crypto_sha1_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha1_ctx>();
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: len is non-zero, so the caller handed in a buffer of at
        // least len bytes at data; a zero len skips the read like the C.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    // SAFETY: the ctx memory is valid for a full sha1_ctx.
    sha1_update(unsafe { &mut *ctx }, data);
    0
}

// crypto_sha1_final (crypto/sha1.c:86-90).
unsafe extern "C" fn crypto_sha1_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha1_ctx>();
    // SAFETY: out holds SHA1_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, SHA1_DIGEST_SIZE) };
    // SAFETY: the ctx memory is valid for a full sha1_ctx.
    sha1_final(unsafe { &mut *ctx }, out);
    0
}

// crypto_sha1_digest (crypto/sha1.c:92-97): the one-shot sha1().
unsafe extern "C" fn crypto_sha1_digest(
    _desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: len is non-zero, so the caller handed in a buffer of at
        // least len bytes at data; a zero len skips the read like the C.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    // SAFETY: out holds SHA1_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, SHA1_DIGEST_SIZE) };
    sha1(data, out);
    0
}

// crypto_sha1_export (crypto/sha1.c:99-102).
unsafe extern "C" fn crypto_sha1_export(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha1_ctx>();
    // SAFETY: the ctx memory is valid for a full sha1_ctx.
    unsafe { export_ctx(&*ctx, out) }
}

// crypto_sha1_import (crypto/sha1.c:104-107).
unsafe extern "C" fn crypto_sha1_import(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha1_ctx>();
    unsafe { import_ctx(ctx, in_) }
}

// crypto_sha1_export_core (crypto/sha1.c:109-112).
unsafe extern "C" fn crypto_sha1_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha1_ctx>();
    // SAFETY: the ctx memory is valid for a full sha1_ctx.
    unsafe { export_core(&*ctx, out) }
}

// crypto_sha1_import_core (crypto/sha1.c:114-117).
unsafe extern "C" fn crypto_sha1_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha1_ctx>();
    unsafe { import_core(ctx, in_) }
}

// crypto_hmac_sha1_setkey (crypto/sha1.c:122-127).
unsafe extern "C" fn crypto_hmac_sha1_setkey(
    tfm: *mut bindings::crypto_shash,
    raw_key: *const u8,
    keylen: c_uint,
) -> c_int {
    let raw_key = if keylen == 0 {
        &[][..]
    } else {
        // SAFETY: keylen is non-zero, so the caller handed in a buffer of at
        // least keylen bytes at raw_key; a zero keylen skips the read.
        unsafe { core::slice::from_raw_parts(raw_key, keylen as usize) }
    };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha1_key>();
    // SAFETY: the key memory is valid for a full hmac_sha1_key.
    hmac_sha1_preparekey(unsafe { &mut *key }, raw_key);
    0
}

// crypto_hmac_sha1_init (crypto/sha1.c:129-133).
unsafe extern "C" fn crypto_hmac_sha1_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha1_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha1_ctx>();
    // SAFETY: key was prepared by setkey; ctx memory is valid for a full
    // hmac_sha1_ctx.
    hmac_sha1_init(unsafe { &mut *ctx }, unsafe { &*key });
    0
}

// crypto_hmac_sha1_update (crypto/sha1.c:135-140), the static inline
// hmac_sha1_update on the embedded sha_ctx.
unsafe extern "C" fn crypto_hmac_sha1_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha1_ctx>();
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: len is non-zero, so the caller handed in a buffer of at
        // least len bytes at data; a zero len skips the read like the C.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    // SAFETY: the ctx memory is valid for a full hmac_sha1_ctx.
    hmac_sha1_update(unsafe { &mut *ctx }, data);
    0
}

// crypto_hmac_sha1_final (crypto/sha1.c:142-146).
unsafe extern "C" fn crypto_hmac_sha1_final(
    desc: *mut bindings::shash_desc,
    out: *mut u8,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha1_ctx>();
    // SAFETY: out holds SHA1_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, SHA1_DIGEST_SIZE) };
    // SAFETY: the ctx memory is valid for a full hmac_sha1_ctx.
    hmac_sha1_final(unsafe { &mut *ctx }, out);
    0
}

// crypto_hmac_sha1_digest (crypto/sha1.c:148-153): the one-shot hmac_sha1().
unsafe extern "C" fn crypto_hmac_sha1_digest(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha1_key>();
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: len is non-zero, so the caller handed in a buffer of at
        // least len bytes at data; a zero len skips the read like the C.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    // SAFETY: out holds SHA1_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, SHA1_DIGEST_SIZE) };
    // SAFETY: key was prepared by setkey.
    hmac_sha1(unsafe { &*key }, data, out);
    0
}

// crypto_hmac_sha1_export (crypto/sha1.c:155-158): the embedded sha_ctx.
unsafe extern "C" fn crypto_hmac_sha1_export(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha1_ctx>();
    // SAFETY: the ctx memory is valid for a full hmac_sha1_ctx.
    unsafe { export_ctx(&(*ctx).sha_ctx, out) }
}

// crypto_hmac_sha1_import (crypto/sha1.c:160-166): restore the ostate from
// the tfm key before importing the sha ctx.
unsafe extern "C" fn crypto_hmac_sha1_import(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha1_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha1_ctx>();
    // SAFETY: key was prepared by setkey; ctx memory is valid for a full
    // hmac_sha1_ctx.
    unsafe { (*ctx).ostate.h = (*key).ostate.h };
    unsafe { import_ctx(&raw mut (*ctx).sha_ctx, in_) }
}

// crypto_hmac_sha1_export_core (crypto/sha1.c:168-171).
unsafe extern "C" fn crypto_hmac_sha1_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha1_ctx>();
    // SAFETY: the ctx memory is valid for a full hmac_sha1_ctx.
    unsafe { export_core(&(*ctx).sha_ctx, out) }
}

// crypto_hmac_sha1_import_core (crypto/sha1.c:173-179): restore the ostate
// from the tfm key before importing the sha ctx.
unsafe extern "C" fn crypto_hmac_sha1_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha1_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha1_ctx>();
    // SAFETY: key was prepared by setkey; ctx memory is valid for a full
    // hmac_sha1_ctx.
    unsafe { (*ctx).ostate.h = (*key).ostate.h };
    unsafe { import_core(&raw mut (*ctx).sha_ctx, in_) }
}

// One KBox per registered algorithm; the crypto core keeps the heap address
// stable for the lifetime of the module.  Fields mirror crypto/sha1.c
// algs[] (:181-199) for the plain sha1 entry.
fn build_sha1_alg(module: &ThisModule) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.init = Some(crypto_sha1_init);
    alg.update = Some(crypto_sha1_update);
    alg.final_ = Some(crypto_sha1_final);
    alg.digest = Some(crypto_sha1_digest);
    alg.export = Some(crypto_sha1_export);
    alg.import = Some(crypto_sha1_import);
    alg.export_core = Some(crypto_sha1_export_core);
    alg.import_core = Some(crypto_sha1_import_core);
    alg.descsize = core::mem::size_of::<bindings::sha1_ctx>() as c_uint;
    // SAFETY: shash_alg_halg returns the common hash part of alg.
    let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
    unsafe {
        (*halg).digestsize = SHA1_DIGEST_SIZE as c_uint;
        (*halg).statesize = SHA1_SHASH_STATE_SIZE as c_uint;
        // cra_priority 300 and cra_blocksize 64 (crypto/sha1.c:182-186);
        // cra_flags and cra_ctxsize stay zeroed like the C.
        (*halg).base.cra_priority = 300;
        (*halg).base.cra_blocksize = SHA1_BLOCK_SIZE as c_uint;
        // module.as_ptr() is NULL when builtin; the crypto core tolerates
        // NULL, and a builtin module cannot unload.
        (*halg).base.cra_module = module.as_ptr();
        bindings::shash_set_name(&mut (*halg).base, c"sha1".to_bytes_with_nul().as_ptr());
        bindings::shash_set_driver_name(&mut (*halg).base, c"sha1-lib".as_ptr().cast());
    }
    Ok(alg)
}

// Fields mirror crypto/sha1.c algs[] (:200-221) for the hmac(sha1) entry.
fn build_hmac_alg(module: &ThisModule) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.setkey = Some(crypto_hmac_sha1_setkey);
    alg.init = Some(crypto_hmac_sha1_init);
    alg.update = Some(crypto_hmac_sha1_update);
    alg.final_ = Some(crypto_hmac_sha1_final);
    alg.digest = Some(crypto_hmac_sha1_digest);
    alg.export = Some(crypto_hmac_sha1_export);
    alg.import = Some(crypto_hmac_sha1_import);
    alg.export_core = Some(crypto_hmac_sha1_export_core);
    alg.import_core = Some(crypto_hmac_sha1_import_core);
    alg.descsize = core::mem::size_of::<bindings::hmac_sha1_ctx>() as c_uint;
    // SAFETY: shash_alg_halg returns the common hash part of alg.
    let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
    unsafe {
        (*halg).digestsize = SHA1_DIGEST_SIZE as c_uint;
        (*halg).statesize = SHA1_SHASH_STATE_SIZE as c_uint;
        // cra_priority 300, cra_blocksize 64 and cra_ctxsize
        // sizeof(struct hmac_sha1_key) (crypto/sha1.c:203-207).
        (*halg).base.cra_priority = 300;
        (*halg).base.cra_blocksize = SHA1_BLOCK_SIZE as c_uint;
        (*halg).base.cra_ctxsize = core::mem::size_of::<bindings::hmac_sha1_key>() as c_uint;
        // module.as_ptr() is NULL when builtin; the crypto core tolerates
        // NULL, and a builtin module cannot unload.
        (*halg).base.cra_module = module.as_ptr();
        bindings::shash_set_name(
            &mut (*halg).base,
            c"hmac(sha1)".to_bytes_with_nul().as_ptr(),
        );
        bindings::shash_set_driver_name(&mut (*halg).base, c"hmac-sha1-lib".as_ptr().cast());
    }
    Ok(alg)
}

struct Sha1Shash {
    sha1: KBox<bindings::shash_alg>,
    hmac: KBox<bindings::shash_alg>,
}

// SAFETY: each pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointers; only drop unregisters them.
unsafe impl Send for Sha1Shash {}
// SAFETY: after registration only the crypto core mutates the algs; drop is the
// sole unregister path.
unsafe impl Sync for Sha1Shash {}

impl kernel::Module for Sha1Shash {
    fn init(module: &'static ThisModule) -> Result<Self> {
        let mut sha1_alg = build_sha1_alg(module)?;
        let mut hmac_alg = build_hmac_alg(module)?;
        // SAFETY: register and unregister use the same stable heap addresses.
        // The order mirrors crypto_register_shashes(algs, 2) (crypto/sha1.c
        // :228-230); on partial failure unregister the first alg, mirroring
        // the C rollback.
        let ret = unsafe { bindings::crypto_register_shash(&mut *sha1_alg) };
        if ret != 0 {
            return Err(Error::from_errno(ret));
        }
        let ret = unsafe { bindings::crypto_register_shash(&mut *hmac_alg) };
        if ret != 0 {
            unsafe { bindings::crypto_unregister_shash(&mut *sha1_alg) };
            return Err(Error::from_errno(ret));
        }
        Ok(Self {
            sha1: sha1_alg,
            hmac: hmac_alg,
        })
    }
}

impl Drop for Sha1Shash {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe {
            bindings::crypto_unregister_shash(&mut *self.sha1);
            bindings::crypto_unregister_shash(&mut *self.hmac);
        }
    }
}
