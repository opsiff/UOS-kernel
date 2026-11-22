// SPDX-License-Identifier: GPL-2.0

//! SHA-384, SHA-512, HMAC-SHA384 and HMAC-SHA512 shash module crate for
//! RFC-004.  Registers the "sha384", "sha512", "hmac(sha384)" and
//! "hmac(sha512)" shashes (drivers "sha384-lib", "sha512-lib",
//! "hmac-sha384-lib", "hmac-sha512-lib"), mirroring crypto/sha512.c
//! (crypto_sha384_* at :69-113, crypto_sha512_* at :118-162,
//! crypto_hmac_sha384_* at :169-229, crypto_hmac_sha512_* at :236-296,
//! algs[] at :300-377, crypto_register_shashes at :381,
//! MODULE_ALIAS_CRYPTO at :394-401), the RUST=n fallback.  The library core
//! (lib/crypto/sha512.c) stays in C and is bundled: this crate binds its
//! sha384_*, sha512_* and hmac_sha*_* exported entry points through the
//! bindings instead of duplicating the compression, and crypto/Makefile
//! gates crypto/sha512.o out in the Rust state so the two never register
//! together.

use kernel::{bindings, prelude::*};

// SHA512_SHASH_STATE_SIZE (crypto/sha512.c:22): sizeof(struct __sha512_ctx)
// plus one u8 carrying the partial-block remainder.
const SHA512_SHASH_STATE_SIZE: usize = 209;

module! {
    type: Sha512Shash,
    name: "sha512_shash",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for SHA-384, SHA-512, HMAC-SHA384, and HMAC-SHA512 (Rust)",
    license: "GPL",
    alias: [
        "sha384",
        "crypto-sha384",
        "sha384-lib",
        "crypto-sha384-lib",
        "sha512",
        "crypto-sha512",
        "sha512-lib",
        "crypto-sha512-lib",
        "hmac(sha384)",
        "crypto-hmac(sha384)",
        "hmac-sha384-lib",
        "crypto-hmac-sha384-lib",
        "hmac(sha512)",
        "crypto-hmac(sha512)",
        "hmac-sha512-lib",
        "crypto-hmac-sha512-lib",
    ],
}

// __crypto_sha512_export (crypto/sha512.c:29-41): the shash state format is
// the ctx with a block-aligned bytecount_lo plus the partial byte appended.
unsafe fn export_ctx(ctx: &bindings::__sha512_ctx, out: *mut core::ffi::c_void) -> c_int {
    let dst = out.cast::<u8>();
    let size = core::mem::size_of::<bindings::__sha512_ctx>();
    let partial = (ctx.bytecount_lo % bindings::SHA512_BLOCK_SIZE as u64) as u8;
    // SAFETY: dst holds statesize (size + 1) writable bytes per the C ABI;
    // the copy reads exactly size bytes from ctx.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (ctx as *const bindings::__sha512_ctx).cast::<u8>(),
            dst,
            size,
        );
        // ctx->bytecount_lo -= partial before the copy (C :32-33): patch the
        // field in place.  The crypto core hands out through untyped buffers
        // with no alignment promise (it can sit in a u8 array), so the write
        // must not assume 8-byte alignment, unlike the C memcpy.
        dst.add(core::mem::offset_of!(bindings::__sha512_ctx, bytecount_lo))
            .cast::<u64>()
            .write_unaligned(ctx.bytecount_lo.wrapping_sub(u64::from(partial)));
        dst.add(size).write(partial);
    }
    0
}

// __crypto_sha512_import (crypto/sha512.c:43-51).
unsafe fn import_ctx(ctx: *mut bindings::__sha512_ctx, in_: *const core::ffi::c_void) -> c_int {
    let src = in_.cast::<u8>();
    let dst = ctx.cast::<u8>();
    let size = core::mem::size_of::<bindings::__sha512_ctx>();
    // SAFETY: src holds statesize readable bytes and dst the desc ctx
    // writable bytes per the C ABI.
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, size);
        // ctx->bytecount_lo += *p (C :48).
        (*ctx).bytecount_lo = (*ctx).bytecount_lo.wrapping_add(u64::from(*src.add(size)));
    }
    0
}

// __crypto_sha512_export_core (crypto/sha512.c:53-58): only the state and the
// bytecounts, up to offsetof(struct __sha512_ctx, buf).
unsafe fn export_core(ctx: &bindings::__sha512_ctx, out: *mut core::ffi::c_void) -> c_int {
    let size = core::mem::offset_of!(bindings::__sha512_ctx, buf);
    // SAFETY: out holds at least size writable bytes per the C ABI; the copy
    // reads exactly size bytes from ctx.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (ctx as *const bindings::__sha512_ctx).cast::<u8>(),
            out.cast::<u8>(),
            size,
        );
    }
    0
}

// __crypto_sha512_import_core (crypto/sha512.c:60-64).
unsafe fn import_core(ctx: *mut bindings::__sha512_ctx, in_: *const core::ffi::c_void) -> c_int {
    let size = core::mem::offset_of!(bindings::__sha512_ctx, buf);
    // SAFETY: in_ holds size readable bytes and ctx the desc ctx writable
    // bytes per the C ABI.
    unsafe {
        core::ptr::copy_nonoverlapping(in_.cast::<u8>(), ctx.cast::<u8>(), size);
    }
    0
}

// crypto_sha384_init (crypto/sha512.c:69-73).
unsafe extern "C" fn sha384_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha384_ctx>();
    // SAFETY: the ctx memory is valid for a full sha384_ctx.
    unsafe { bindings::sha384_init(ctx) };
    0
}

// crypto_sha512_init (crypto/sha512.c:118-122).
unsafe extern "C" fn sha512_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha512_ctx>();
    // SAFETY: the ctx memory is valid for a full sha512_ctx.
    unsafe { bindings::sha512_init(ctx) };
    0
}

// crypto_sha384_update and crypto_sha512_update (crypto/sha512.c:75-80 and
// :124-129), the static inlines sha384_update and sha512_update, which are
// both __sha512_update on the embedded __sha512_ctx.  All four desc contexts
// embed the __sha512_ctx at offset 0 (sha384_ctx.ctx, sha512_ctx.ctx,
// hmac_sha384_ctx.ctx.sha_ctx, hmac_sha512_ctx.ctx.sha_ctx), so one callback
// serves all four algorithms, like the C side sharing one update through the
// same inlines.
unsafe extern "C" fn sha512_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    // SAFETY: desc owns the desc ctx; data holds len readable bytes.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::__sha512_ctx>();
    // SAFETY: ctx is the embedded __sha512_ctx of a valid desc ctx.
    unsafe { bindings::__sha512_update(ctx, data.cast(), len as usize) };
    0
}

// crypto_sha384_final (crypto/sha512.c:82-86).
unsafe extern "C" fn sha384_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha384_ctx>();
    // SAFETY: ctx is valid; out holds SHA384_DIGEST_SIZE writable bytes.
    unsafe { bindings::sha384_final(ctx, out) };
    0
}

// crypto_sha512_final (crypto/sha512.c:131-135).
unsafe extern "C" fn sha512_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha512_ctx>();
    // SAFETY: ctx is valid; out holds SHA512_DIGEST_SIZE writable bytes.
    unsafe { bindings::sha512_final(ctx, out) };
    0
}

// crypto_sha384_digest (crypto/sha512.c:88-93): the one-shot sha384().
unsafe extern "C" fn sha384_digest(
    _desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: data holds len readable bytes and out SHA384_DIGEST_SIZE
    // writable bytes; a zero len is answered without reading data
    // (lib/crypto/sha512.c __sha512_update early exit), so the crypto
    // core's NULL data for len 0 passes through like the C digest.
    unsafe { bindings::sha384(data.cast(), len as usize, out) };
    0
}

// crypto_sha512_digest (crypto/sha512.c:137-142): the one-shot sha512().
unsafe extern "C" fn sha512_digest(
    _desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: data holds len readable bytes and out SHA512_DIGEST_SIZE
    // writable bytes; a zero len is answered without reading data.
    unsafe { bindings::sha512(data.cast(), len as usize, out) };
    0
}

// crypto_sha384_export (crypto/sha512.c:95-98).
unsafe extern "C" fn sha384_export(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha384_ctx>();
    // SAFETY: the ctx memory is valid for a full sha384_ctx.
    unsafe { export_ctx(&(*ctx).ctx, out) }
}

// crypto_sha384_import (crypto/sha512.c:100-103).
unsafe extern "C" fn sha384_import(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha384_ctx>();
    unsafe { import_ctx(&raw mut (*ctx).ctx, in_) }
}

// crypto_sha384_export_core (crypto/sha512.c:105-108).
unsafe extern "C" fn sha384_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha384_ctx>();
    // SAFETY: the ctx memory is valid for a full sha384_ctx.
    unsafe { export_core(&(*ctx).ctx, out) }
}

// crypto_sha384_import_core (crypto/sha512.c:110-113).
unsafe extern "C" fn sha384_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha384_ctx>();
    unsafe { import_core(&raw mut (*ctx).ctx, in_) }
}

// crypto_sha512_export (crypto/sha512.c:144-147).
unsafe extern "C" fn sha512_export(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha512_ctx>();
    // SAFETY: the ctx memory is valid for a full sha512_ctx.
    unsafe { export_ctx(&(*ctx).ctx, out) }
}

// crypto_sha512_import (crypto/sha512.c:149-152).
unsafe extern "C" fn sha512_import(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha512_ctx>();
    unsafe { import_ctx(&raw mut (*ctx).ctx, in_) }
}

// crypto_sha512_export_core (crypto/sha512.c:154-157).
unsafe extern "C" fn sha512_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha512_ctx>();
    // SAFETY: the ctx memory is valid for a full sha512_ctx.
    unsafe { export_core(&(*ctx).ctx, out) }
}

// crypto_sha512_import_core (crypto/sha512.c:159-162).
unsafe extern "C" fn sha512_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha512_ctx>();
    unsafe { import_core(&raw mut (*ctx).ctx, in_) }
}

// crypto_hmac_sha384_setkey (crypto/sha512.c:169-174).
unsafe extern "C" fn hmac_sha384_setkey(
    tfm: *mut bindings::crypto_shash,
    raw_key: *const u8,
    keylen: c_uint,
) -> c_int {
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha384_key>();
    // SAFETY: the key memory is valid for a full hmac_sha384_key; raw_key
    // holds keylen readable bytes (all key lengths are supported, and a zero
    // keylen needs no key read).
    unsafe { bindings::hmac_sha384_preparekey(key, raw_key.cast(), keylen as usize) };
    0
}

// crypto_hmac_sha512_setkey (crypto/sha512.c:236-241).
unsafe extern "C" fn hmac_sha512_setkey(
    tfm: *mut bindings::crypto_shash,
    raw_key: *const u8,
    keylen: c_uint,
) -> c_int {
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha512_key>();
    // SAFETY: the key memory is valid for a full hmac_sha512_key; raw_key
    // holds keylen readable bytes (a zero keylen needs no key read).
    unsafe { bindings::hmac_sha512_preparekey(key, raw_key.cast(), keylen as usize) };
    0
}

// crypto_hmac_sha384_init (crypto/sha512.c:176-180): the static inline
// hmac_sha384_init is __hmac_sha512_init on the embedded key.
unsafe extern "C" fn hmac_sha384_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha384_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha384_ctx>();
    // SAFETY: key was prepared by setkey; ctx memory is valid for a full
    // hmac_sha384_ctx.
    unsafe { bindings::__hmac_sha512_init(&raw mut (*ctx).ctx, &(*key).key) };
    0
}

// crypto_hmac_sha512_init (crypto/sha512.c:243-247).
unsafe extern "C" fn hmac_sha512_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha512_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha512_ctx>();
    // SAFETY: key was prepared by setkey; ctx memory is valid for a full
    // hmac_sha512_ctx.
    unsafe { bindings::__hmac_sha512_init(&raw mut (*ctx).ctx, &(*key).key) };
    0
}

// crypto_hmac_sha384_final (crypto/sha512.c:189-193).
unsafe extern "C" fn hmac_sha384_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha384_ctx>();
    // SAFETY: ctx is valid; out holds SHA384_DIGEST_SIZE writable bytes.
    unsafe { bindings::hmac_sha384_final(ctx, out) };
    0
}

// crypto_hmac_sha512_final (crypto/sha512.c:256-260).
unsafe extern "C" fn hmac_sha512_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha512_ctx>();
    // SAFETY: ctx is valid; out holds SHA512_DIGEST_SIZE writable bytes.
    unsafe { bindings::hmac_sha512_final(ctx, out) };
    0
}

// crypto_hmac_sha384_digest (crypto/sha512.c:195-201): the one-shot
// hmac_sha384() on the prepared tfm key.
unsafe extern "C" fn hmac_sha384_digest(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha384_key>();
    // SAFETY: key was prepared by setkey; data holds len readable bytes and
    // out SHA384_DIGEST_SIZE writable bytes.
    unsafe { bindings::hmac_sha384(key, data.cast(), len as usize, out) };
    0
}

// crypto_hmac_sha512_digest (crypto/sha512.c:262-268): the one-shot
// hmac_sha512() on the prepared tfm key.
unsafe extern "C" fn hmac_sha512_digest(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha512_key>();
    // SAFETY: key was prepared by setkey; data holds len readable bytes and
    // out SHA512_DIGEST_SIZE writable bytes.
    unsafe { bindings::hmac_sha512(key, data.cast(), len as usize, out) };
    0
}

// crypto_hmac_sha384_export (crypto/sha512.c:203-206): the embedded
// sha_ctx part carries the shash state.
unsafe extern "C" fn hmac_sha384_export(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha384_ctx>();
    // SAFETY: the ctx memory is valid for a full hmac_sha384_ctx.
    unsafe { export_ctx(&(*ctx).ctx.sha_ctx, out) }
}

// crypto_hmac_sha384_import (crypto/sha512.c:208-214): restore ostate from
// the tfm key before importing the embedded sha_ctx part.
unsafe extern "C" fn hmac_sha384_import(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha384_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha384_ctx>();
    // SAFETY: ctx and key belong to this operation.
    unsafe { (*ctx).ctx.ostate = (*key).key.ostate };
    unsafe { import_ctx(&raw mut (*ctx).ctx.sha_ctx, in_) }
}

// crypto_hmac_sha384_export_core (crypto/sha512.c:216-220).
unsafe extern "C" fn hmac_sha384_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha384_ctx>();
    // SAFETY: the ctx memory is valid for a full hmac_sha384_ctx.
    unsafe { export_core(&(*ctx).ctx.sha_ctx, out) }
}

// crypto_hmac_sha384_import_core (crypto/sha512.c:222-229): restore ostate
// from the tfm key before importing the embedded sha_ctx part.
unsafe extern "C" fn hmac_sha384_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha384_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha384_ctx>();
    // SAFETY: ctx and key belong to this operation.
    unsafe { (*ctx).ctx.ostate = (*key).key.ostate };
    unsafe { import_core(&raw mut (*ctx).ctx.sha_ctx, in_) }
}

// crypto_hmac_sha512_export (crypto/sha512.c:270-273).
unsafe extern "C" fn hmac_sha512_export(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha512_ctx>();
    // SAFETY: the ctx memory is valid for a full hmac_sha512_ctx.
    unsafe { export_ctx(&(*ctx).ctx.sha_ctx, out) }
}

// crypto_hmac_sha512_import (crypto/sha512.c:275-281): restore ostate from
// the tfm key before importing the embedded sha_ctx part.
unsafe extern "C" fn hmac_sha512_import(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha512_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha512_ctx>();
    // SAFETY: ctx and key belong to this operation.
    unsafe { (*ctx).ctx.ostate = (*key).key.ostate };
    unsafe { import_ctx(&raw mut (*ctx).ctx.sha_ctx, in_) }
}

// crypto_hmac_sha512_export_core (crypto/sha512.c:283-287).
unsafe extern "C" fn hmac_sha512_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha512_ctx>();
    // SAFETY: the ctx memory is valid for a full hmac_sha512_ctx.
    unsafe { export_core(&(*ctx).ctx.sha_ctx, out) }
}

// crypto_hmac_sha512_import_core (crypto/sha512.c:289-296): restore ostate
// from the tfm key before importing the embedded sha_ctx part.
unsafe extern "C" fn hmac_sha512_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha512_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha512_ctx>();
    // SAFETY: ctx and key belong to this operation.
    unsafe { (*ctx).ctx.ostate = (*key).key.ostate };
    unsafe { import_core(&raw mut (*ctx).ctx.sha_ctx, in_) }
}

// Per-algorithm callback set.  update is shared (see sha512_update); the rest
// differ per algorithm, like the algs[] entries they mirror.
struct Sha512Ops {
    init: unsafe extern "C" fn(*mut bindings::shash_desc) -> c_int,
    final_: unsafe extern "C" fn(*mut bindings::shash_desc, *mut u8) -> c_int,
    digest: unsafe extern "C" fn(*mut bindings::shash_desc, *const u8, c_uint, *mut u8) -> c_int,
    setkey: Option<unsafe extern "C" fn(*mut bindings::crypto_shash, *const u8, c_uint) -> c_int>,
    export: unsafe extern "C" fn(*mut bindings::shash_desc, *mut core::ffi::c_void) -> c_int,
    import: unsafe extern "C" fn(*mut bindings::shash_desc, *const core::ffi::c_void) -> c_int,
    export_core: unsafe extern "C" fn(*mut bindings::shash_desc, *mut core::ffi::c_void) -> c_int,
    import_core: unsafe extern "C" fn(*mut bindings::shash_desc, *const core::ffi::c_void) -> c_int,
}

// Per-algorithm sizes, mirroring crypto/sha512.c algs[] digestsize, block
// size, cra_ctxsize and descsize fields.
struct Sha512Sizes {
    digest: usize,
    block: usize,
    tfm_ctx: usize,
    desc_ctx: usize,
}

fn build_alg(
    module: &ThisModule,
    ops: Sha512Ops,
    sizes: Sha512Sizes,
    name: &core::ffi::CStr,
    driver_name: &core::ffi::CStr,
) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.init = Some(ops.init);
    alg.update = Some(sha512_update);
    alg.final_ = Some(ops.final_);
    alg.digest = Some(ops.digest);
    alg.setkey = ops.setkey;
    alg.export = Some(ops.export);
    alg.import = Some(ops.import);
    alg.export_core = Some(ops.export_core);
    alg.import_core = Some(ops.import_core);
    alg.descsize = sizes.desc_ctx as c_uint;
    // SAFETY: shash_alg_halg returns the common hash part of alg.
    let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
    unsafe {
        (*halg).digestsize = sizes.digest as c_uint;
        (*halg).statesize = SHA512_SHASH_STATE_SIZE as c_uint;
        (*halg).base.cra_priority = 300;
        (*halg).base.cra_blocksize = sizes.block as c_uint;
        (*halg).base.cra_ctxsize = sizes.tfm_ctx as c_uint;
        // module.as_ptr() is NULL when builtin; the crypto core tolerates
        // NULL, and a builtin module cannot unload.
        (*halg).base.cra_module = module.as_ptr();
        bindings::shash_set_name(&mut (*halg).base, name.to_bytes_with_nul().as_ptr());
        bindings::shash_set_driver_name(&mut (*halg).base, driver_name.as_ptr().cast());
    }
    Ok(alg)
}

struct Sha512Shash {
    sha384: KBox<bindings::shash_alg>,
    sha512: KBox<bindings::shash_alg>,
    hmac_sha384: KBox<bindings::shash_alg>,
    hmac_sha512: KBox<bindings::shash_alg>,
}

// SAFETY: each pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointers; only drop unregisters them.
unsafe impl Send for Sha512Shash {}
// SAFETY: after registration only the crypto core mutates the algs; drop is
// the sole unregister path.
unsafe impl Sync for Sha512Shash {}

impl kernel::Module for Sha512Shash {
    fn init(module: &'static ThisModule) -> Result<Self> {
        let mut sha384 = build_alg(
            module,
            Sha512Ops {
                init: sha384_init,
                final_: sha384_final,
                digest: sha384_digest,
                setkey: None,
                export: sha384_export,
                import: sha384_import,
                export_core: sha384_export_core,
                import_core: sha384_import_core,
            },
            Sha512Sizes {
                digest: bindings::SHA384_DIGEST_SIZE as usize,
                block: bindings::SHA384_BLOCK_SIZE as usize,
                tfm_ctx: 0,
                desc_ctx: core::mem::size_of::<bindings::sha384_ctx>(),
            },
            c"sha384",
            c"sha384-lib",
        )?;
        let mut sha512 = build_alg(
            module,
            Sha512Ops {
                init: sha512_init,
                final_: sha512_final,
                digest: sha512_digest,
                setkey: None,
                export: sha512_export,
                import: sha512_import,
                export_core: sha512_export_core,
                import_core: sha512_import_core,
            },
            Sha512Sizes {
                digest: bindings::SHA512_DIGEST_SIZE as usize,
                block: bindings::SHA512_BLOCK_SIZE as usize,
                tfm_ctx: 0,
                desc_ctx: core::mem::size_of::<bindings::sha512_ctx>(),
            },
            c"sha512",
            c"sha512-lib",
        )?;
        let mut hmac_sha384 = build_alg(
            module,
            Sha512Ops {
                init: hmac_sha384_init,
                final_: hmac_sha384_final,
                digest: hmac_sha384_digest,
                setkey: Some(hmac_sha384_setkey),
                export: hmac_sha384_export,
                import: hmac_sha384_import,
                export_core: hmac_sha384_export_core,
                import_core: hmac_sha384_import_core,
            },
            Sha512Sizes {
                digest: bindings::SHA384_DIGEST_SIZE as usize,
                block: bindings::SHA384_BLOCK_SIZE as usize,
                tfm_ctx: core::mem::size_of::<bindings::hmac_sha384_key>(),
                desc_ctx: core::mem::size_of::<bindings::hmac_sha384_ctx>(),
            },
            c"hmac(sha384)",
            c"hmac-sha384-lib",
        )?;
        let mut hmac_sha512 = build_alg(
            module,
            Sha512Ops {
                init: hmac_sha512_init,
                final_: hmac_sha512_final,
                digest: hmac_sha512_digest,
                setkey: Some(hmac_sha512_setkey),
                export: hmac_sha512_export,
                import: hmac_sha512_import,
                export_core: hmac_sha512_export_core,
                import_core: hmac_sha512_import_core,
            },
            Sha512Sizes {
                digest: bindings::SHA512_DIGEST_SIZE as usize,
                block: bindings::SHA512_BLOCK_SIZE as usize,
                tfm_ctx: core::mem::size_of::<bindings::hmac_sha512_key>(),
                desc_ctx: core::mem::size_of::<bindings::hmac_sha512_ctx>(),
            },
            c"hmac(sha512)",
            c"hmac-sha512-lib",
        )?;

        // SAFETY: register and unregister use the same stable heap
        // addresses.  The order mirrors crypto_register_shashes(algs, 4)
        // (crypto/sha512.c:378-383); on partial failure unregister the ones
        // already registered, mirroring the C rollback.
        let ret = unsafe { bindings::crypto_register_shash(&mut *sha384) };
        if ret != 0 {
            return Err(Error::from_errno(ret));
        }
        let ret = unsafe { bindings::crypto_register_shash(&mut *sha512) };
        if ret != 0 {
            unsafe { bindings::crypto_unregister_shash(&mut *sha384) };
            return Err(Error::from_errno(ret));
        }
        let ret = unsafe { bindings::crypto_register_shash(&mut *hmac_sha384) };
        if ret != 0 {
            unsafe {
                bindings::crypto_unregister_shash(&mut *sha384);
                bindings::crypto_unregister_shash(&mut *sha512);
            }
            return Err(Error::from_errno(ret));
        }
        let ret = unsafe { bindings::crypto_register_shash(&mut *hmac_sha512) };
        if ret != 0 {
            unsafe {
                bindings::crypto_unregister_shash(&mut *sha384);
                bindings::crypto_unregister_shash(&mut *sha512);
                bindings::crypto_unregister_shash(&mut *hmac_sha384);
            }
            return Err(Error::from_errno(ret));
        }

        Ok(Self {
            sha384,
            sha512,
            hmac_sha384,
            hmac_sha512,
        })
    }
}

impl Drop for Sha512Shash {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe {
            bindings::crypto_unregister_shash(&mut *self.sha384);
            bindings::crypto_unregister_shash(&mut *self.sha512);
            bindings::crypto_unregister_shash(&mut *self.hmac_sha384);
            bindings::crypto_unregister_shash(&mut *self.hmac_sha512);
        }
    }
}
