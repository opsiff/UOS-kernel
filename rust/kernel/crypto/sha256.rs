// SPDX-License-Identifier: GPL-2.0

//! SHA-224, SHA-256, HMAC-SHA224 and HMAC-SHA256 shash module crate for
//! RFC-004.  Registers the "sha224", "sha256", "hmac(sha224)" and
//! "hmac(sha256)" shashes (drivers "sha224-lib", "sha256-lib",
//! "hmac-sha224-lib", "hmac-sha256-lib"), mirroring crypto/sha256.c
//! (crypto_sha224_* at :70-114, crypto_sha256_* at :120-164,
//! crypto_hmac_sha224_* at :171-231, crypto_hmac_sha256_* at :238-298,
//! algs[] at :302-379, crypto_register_shashes at :381-384,
//! MODULE_ALIAS_CRYPTO at :396-403), the RUST=n fallback.  The library core
//! (lib/crypto/sha256.c) stays in C and is bundled: this crate binds its
//! sha224_*, sha256_* and hmac_sha*_* exported entry points through the
//! bindings instead of duplicating the compression, and crypto/Makefile
//! gates crypto/sha256.o out in the Rust state so the two never register
//! together.

use kernel::{bindings, prelude::*};

// SHA256_SHASH_STATE_SIZE (crypto/sha256.c:23): sizeof(struct __sha256_ctx)
// plus one u8 carrying the partial-block remainder.
const SHA256_SHASH_STATE_SIZE: usize = core::mem::size_of::<bindings::__sha256_ctx>() + 1;

// The static layout assertions at crypto/sha256.c:24-27: the shash state
// format equals the library SHA context layout, so the export/import byte
// format is the one every legacy driver understands.
const _: () = assert!(core::mem::offset_of!(bindings::__sha256_ctx, state) == 0);
const _: () = assert!(core::mem::offset_of!(bindings::__sha256_ctx, bytecount) == 32);
const _: () = assert!(core::mem::offset_of!(bindings::__sha256_ctx, buf) == 40);
const _: () = assert!(core::mem::size_of::<bindings::__sha256_ctx>() + 1 == 105);

module! {
    type: Sha256Shash,
    name: "sha256_shash",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for SHA-224, SHA-256, HMAC-SHA224, and HMAC-SHA256 (Rust)",
    license: "GPL",
    alias: [
        "sha224",
        "crypto-sha224",
        "sha224-lib",
        "crypto-sha224-lib",
        "sha256",
        "crypto-sha256",
        "sha256-lib",
        "crypto-sha256-lib",
        "hmac(sha224)",
        "crypto-hmac(sha224)",
        "hmac-sha224-lib",
        "crypto-hmac-sha224-lib",
        "hmac(sha256)",
        "crypto-hmac(sha256)",
        "hmac-sha256-lib",
        "crypto-hmac-sha256-lib",
    ],
}

// __crypto_sha256_export (crypto/sha256.c:29-41): the shash state format is
// the ctx with a block-aligned bytecount plus the partial byte appended.
unsafe fn export_ctx(ctx: &bindings::__sha256_ctx, out: *mut core::ffi::c_void) -> c_int {
    let dst = out.cast::<u8>();
    let size = core::mem::size_of::<bindings::__sha256_ctx>();
    let partial = (ctx.bytecount % bindings::SHA256_BLOCK_SIZE as u64) as u8;
    // SAFETY: dst holds statesize (size + 1) writable bytes per the C ABI;
    // the copy reads exactly size bytes from ctx.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (ctx as *const bindings::__sha256_ctx).cast::<u8>(),
            dst,
            size,
        );
        // ctx->bytecount -= partial before the copy (C :32-33): patch the
        // field in place.  The crypto core hands out through untyped buffers
        // with no alignment promise (it can sit in a u8 array), so the write
        // must not assume 8-byte alignment, unlike the C memcpy.
        dst.add(core::mem::offset_of!(bindings::__sha256_ctx, bytecount))
            .cast::<u64>()
            .write_unaligned(ctx.bytecount.wrapping_sub(u64::from(partial)));
        dst.add(size).write(partial);
    }
    0
}

// __crypto_sha256_import (crypto/sha256.c:43-51).
unsafe fn import_ctx(ctx: *mut bindings::__sha256_ctx, in_: *const core::ffi::c_void) -> c_int {
    let src = in_.cast::<u8>();
    let dst = ctx.cast::<u8>();
    let size = core::mem::size_of::<bindings::__sha256_ctx>();
    // SAFETY: src holds statesize readable bytes and dst the desc ctx
    // writable bytes per the C ABI.
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, size);
        // ctx->bytecount += *p (C :48).
        (*ctx).bytecount = (*ctx).bytecount.wrapping_add(u64::from(*src.add(size)));
    }
    0
}

// __crypto_sha256_export_core (crypto/sha256.c:53-58): only the state and the
// bytecount, up to offsetof(struct __sha256_ctx, buf).
unsafe fn export_core(ctx: &bindings::__sha256_ctx, out: *mut core::ffi::c_void) -> c_int {
    let size = core::mem::offset_of!(bindings::__sha256_ctx, buf);
    // SAFETY: out holds at least size writable bytes per the C ABI; the copy
    // reads exactly size bytes from ctx.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (ctx as *const bindings::__sha256_ctx).cast::<u8>(),
            out.cast::<u8>(),
            size,
        );
    }
    0
}

// __crypto_sha256_import_core (crypto/sha256.c:60-64).
unsafe fn import_core(ctx: *mut bindings::__sha256_ctx, in_: *const core::ffi::c_void) -> c_int {
    let size = core::mem::offset_of!(bindings::__sha256_ctx, buf);
    // SAFETY: in_ holds size readable bytes and ctx the desc ctx writable
    // bytes per the C ABI.
    unsafe {
        core::ptr::copy_nonoverlapping(in_.cast::<u8>(), ctx.cast::<u8>(), size);
    }
    0
}

// crypto_sha224_init (crypto/sha256.c:70-74).
unsafe extern "C" fn sha224_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha224_ctx>();
    // SAFETY: the ctx memory is valid for a full sha224_ctx.
    unsafe { bindings::sha224_init(ctx) };
    0
}

// crypto_sha256_init (crypto/sha256.c:120-124).
unsafe extern "C" fn sha256_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha256_ctx>();
    // SAFETY: the ctx memory is valid for a full sha256_ctx.
    unsafe { bindings::sha256_init(ctx) };
    0
}

// crypto_sha224_update and crypto_sha256_update (crypto/sha256.c:76-81 and
// :126-131), the static inlines sha224_update and sha256_update, which are
// both __sha256_update on the embedded __sha256_ctx.  All four desc contexts
// embed the __sha256_ctx at offset 0 (sha224_ctx.ctx, sha256_ctx.ctx,
// hmac_sha224_ctx.ctx.sha_ctx, hmac_sha256_ctx.ctx.sha_ctx), so one callback
// serves all four algorithms, like the C side sharing one update through the
// same inlines.
unsafe extern "C" fn sha256_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    // SAFETY: desc owns the desc ctx; data holds len readable bytes.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::__sha256_ctx>();
    // SAFETY: ctx is the embedded __sha256_ctx of a valid desc ctx.
    unsafe { bindings::__sha256_update(ctx, data.cast(), len as usize) };
    0
}

// crypto_sha224_final (crypto/sha256.c:83-87).
unsafe extern "C" fn sha224_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha224_ctx>();
    // SAFETY: ctx is valid; out holds SHA224_DIGEST_SIZE writable bytes.
    unsafe { bindings::sha224_final(ctx, out) };
    0
}

// crypto_sha256_final (crypto/sha256.c:133-137).
unsafe extern "C" fn sha256_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha256_ctx>();
    // SAFETY: ctx is valid; out holds SHA256_DIGEST_SIZE writable bytes.
    unsafe { bindings::sha256_final(ctx, out) };
    0
}

// crypto_sha224_digest (crypto/sha256.c:89-94): the one-shot sha224().
unsafe extern "C" fn sha224_digest(
    _desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: data holds len readable bytes and out SHA224_DIGEST_SIZE
    // writable bytes; a zero len is answered without reading data
    // (lib/crypto/sha256.c __sha256_update early exit), so the crypto
    // core's NULL data for len 0 passes through like the C digest.
    unsafe { bindings::sha224(data.cast(), len as usize, out) };
    0
}

// crypto_sha256_digest (crypto/sha256.c:139-144): the one-shot sha256().
unsafe extern "C" fn sha256_digest(
    _desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: data holds len readable bytes and out SHA256_DIGEST_SIZE
    // writable bytes; a zero len is answered without reading data.
    unsafe { bindings::sha256(data.cast(), len as usize, out) };
    0
}

// crypto_sha224_export (crypto/sha256.c:96-99).
unsafe extern "C" fn sha224_export(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha224_ctx>();
    // SAFETY: the ctx memory is valid for a full sha224_ctx.
    unsafe { export_ctx(&(*ctx).ctx, out) }
}

// crypto_sha224_import (crypto/sha256.c:101-104).
unsafe extern "C" fn sha224_import(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha224_ctx>();
    unsafe { import_ctx(&raw mut (*ctx).ctx, in_) }
}

// crypto_sha224_export_core (crypto/sha256.c:106-109).
unsafe extern "C" fn sha224_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha224_ctx>();
    // SAFETY: the ctx memory is valid for a full sha224_ctx.
    unsafe { export_core(&(*ctx).ctx, out) }
}

// crypto_sha224_import_core (crypto/sha256.c:111-114).
unsafe extern "C" fn sha224_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha224_ctx>();
    unsafe { import_core(&raw mut (*ctx).ctx, in_) }
}

// crypto_sha256_export (crypto/sha256.c:146-149).
unsafe extern "C" fn sha256_export(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha256_ctx>();
    // SAFETY: the ctx memory is valid for a full sha256_ctx.
    unsafe { export_ctx(&(*ctx).ctx, out) }
}

// crypto_sha256_import (crypto/sha256.c:151-154).
unsafe extern "C" fn sha256_import(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha256_ctx>();
    unsafe { import_ctx(&raw mut (*ctx).ctx, in_) }
}

// crypto_sha256_export_core (crypto/sha256.c:156-159).
unsafe extern "C" fn sha256_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha256_ctx>();
    // SAFETY: the ctx memory is valid for a full sha256_ctx.
    unsafe { export_core(&(*ctx).ctx, out) }
}

// crypto_sha256_import_core (crypto/sha256.c:161-164).
unsafe extern "C" fn sha256_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha256_ctx>();
    unsafe { import_core(&raw mut (*ctx).ctx, in_) }
}

// crypto_hmac_sha224_setkey (crypto/sha256.c:171-176).
unsafe extern "C" fn hmac_sha224_setkey(
    tfm: *mut bindings::crypto_shash,
    raw_key: *const u8,
    keylen: c_uint,
) -> c_int {
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha224_key>();
    // SAFETY: the key memory is valid for a full hmac_sha224_key; raw_key
    // holds keylen readable bytes (all key lengths are supported, and a zero
    // keylen needs no key read).
    unsafe { bindings::hmac_sha224_preparekey(key, raw_key.cast(), keylen as usize) };
    0
}

// crypto_hmac_sha256_setkey (crypto/sha256.c:238-243).
unsafe extern "C" fn hmac_sha256_setkey(
    tfm: *mut bindings::crypto_shash,
    raw_key: *const u8,
    keylen: c_uint,
) -> c_int {
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha256_key>();
    // SAFETY: the key memory is valid for a full hmac_sha256_key; raw_key
    // holds keylen readable bytes (a zero keylen needs no key read).
    unsafe { bindings::hmac_sha256_preparekey(key, raw_key.cast(), keylen as usize) };
    0
}

// crypto_hmac_sha224_init (crypto/sha256.c:178-182): the static inline
// hmac_sha224_init is __hmac_sha256_init on the embedded key.
unsafe extern "C" fn hmac_sha224_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha224_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha224_ctx>();
    // SAFETY: key was prepared by setkey; ctx memory is valid for a full
    // hmac_sha224_ctx.
    unsafe { bindings::__hmac_sha256_init(&raw mut (*ctx).ctx, &(*key).key) };
    0
}

// crypto_hmac_sha256_init (crypto/sha256.c:245-249).
unsafe extern "C" fn hmac_sha256_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha256_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha256_ctx>();
    // SAFETY: key was prepared by setkey; ctx memory is valid for a full
    // hmac_sha256_ctx.
    unsafe { bindings::__hmac_sha256_init(&raw mut (*ctx).ctx, &(*key).key) };
    0
}

// crypto_hmac_sha224_final (crypto/sha256.c:191-195).
unsafe extern "C" fn hmac_sha224_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha224_ctx>();
    // SAFETY: ctx is valid; out holds SHA224_DIGEST_SIZE writable bytes.
    unsafe { bindings::hmac_sha224_final(ctx, out) };
    0
}

// crypto_hmac_sha256_final (crypto/sha256.c:258-262).
unsafe extern "C" fn hmac_sha256_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha256_ctx>();
    // SAFETY: ctx is valid; out holds SHA256_DIGEST_SIZE writable bytes.
    unsafe { bindings::hmac_sha256_final(ctx, out) };
    0
}

// crypto_hmac_sha224_digest (crypto/sha256.c:197-203): the one-shot
// hmac_sha224() on the prepared tfm key.
unsafe extern "C" fn hmac_sha224_digest(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha224_key>();
    // SAFETY: key was prepared by setkey; data holds len readable bytes and
    // out SHA224_DIGEST_SIZE writable bytes.
    unsafe { bindings::hmac_sha224(key, data.cast(), len as usize, out) };
    0
}

// crypto_hmac_sha256_digest (crypto/sha256.c:264-270): the one-shot
// hmac_sha256() on the prepared tfm key.
unsafe extern "C" fn hmac_sha256_digest(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha256_key>();
    // SAFETY: key was prepared by setkey; data holds len readable bytes and
    // out SHA256_DIGEST_SIZE writable bytes.
    unsafe { bindings::hmac_sha256(key, data.cast(), len as usize, out) };
    0
}

// crypto_hmac_sha224_export (crypto/sha256.c:205-208): the embedded
// sha_ctx part carries the shash state.
unsafe extern "C" fn hmac_sha224_export(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha224_ctx>();
    // SAFETY: the ctx memory is valid for a full hmac_sha224_ctx.
    unsafe { export_ctx(&(*ctx).ctx.sha_ctx, out) }
}

// crypto_hmac_sha224_import (crypto/sha256.c:210-216): restore ostate from
// the tfm key before importing the embedded sha_ctx part.
unsafe extern "C" fn hmac_sha224_import(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha224_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha224_ctx>();
    // SAFETY: ctx and key belong to this operation.
    unsafe { (*ctx).ctx.ostate = (*key).key.ostate };
    unsafe { import_ctx(&raw mut (*ctx).ctx.sha_ctx, in_) }
}

// crypto_hmac_sha224_export_core (crypto/sha256.c:218-222).
unsafe extern "C" fn hmac_sha224_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha224_ctx>();
    // SAFETY: the ctx memory is valid for a full hmac_sha224_ctx.
    unsafe { export_core(&(*ctx).ctx.sha_ctx, out) }
}

// crypto_hmac_sha224_import_core (crypto/sha256.c:224-231): restore ostate
// from the tfm key before importing the embedded sha_ctx part.
unsafe extern "C" fn hmac_sha224_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha224_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha224_ctx>();
    // SAFETY: ctx and key belong to this operation.
    unsafe { (*ctx).ctx.ostate = (*key).key.ostate };
    unsafe { import_core(&raw mut (*ctx).ctx.sha_ctx, in_) }
}

// crypto_hmac_sha256_export (crypto/sha256.c:272-275).
unsafe extern "C" fn hmac_sha256_export(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha256_ctx>();
    // SAFETY: the ctx memory is valid for a full hmac_sha256_ctx.
    unsafe { export_ctx(&(*ctx).ctx.sha_ctx, out) }
}

// crypto_hmac_sha256_import (crypto/sha256.c:277-283): restore ostate from
// the tfm key before importing the embedded sha_ctx part.
unsafe extern "C" fn hmac_sha256_import(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha256_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha256_ctx>();
    // SAFETY: ctx and key belong to this operation.
    unsafe { (*ctx).ctx.ostate = (*key).key.ostate };
    unsafe { import_ctx(&raw mut (*ctx).ctx.sha_ctx, in_) }
}

// crypto_hmac_sha256_export_core (crypto/sha256.c:285-289).
unsafe extern "C" fn hmac_sha256_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha256_ctx>();
    // SAFETY: the ctx memory is valid for a full hmac_sha256_ctx.
    unsafe { export_core(&(*ctx).ctx.sha_ctx, out) }
}

// crypto_hmac_sha256_import_core (crypto/sha256.c:291-298): restore ostate
// from the tfm key before importing the embedded sha_ctx part.
unsafe extern "C" fn hmac_sha256_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_sha256_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_sha256_ctx>();
    // SAFETY: ctx and key belong to this operation.
    unsafe { (*ctx).ctx.ostate = (*key).key.ostate };
    unsafe { import_core(&raw mut (*ctx).ctx.sha_ctx, in_) }
}

// Per-algorithm callback set.  update is shared (see sha256_update); the rest
// differ per algorithm, like the algs[] entries they mirror.
struct Sha256Ops {
    init: unsafe extern "C" fn(*mut bindings::shash_desc) -> c_int,
    final_: unsafe extern "C" fn(*mut bindings::shash_desc, *mut u8) -> c_int,
    digest: unsafe extern "C" fn(*mut bindings::shash_desc, *const u8, c_uint, *mut u8) -> c_int,
    setkey: Option<unsafe extern "C" fn(*mut bindings::crypto_shash, *const u8, c_uint) -> c_int>,
    export: unsafe extern "C" fn(*mut bindings::shash_desc, *mut core::ffi::c_void) -> c_int,
    import: unsafe extern "C" fn(*mut bindings::shash_desc, *const core::ffi::c_void) -> c_int,
    export_core: unsafe extern "C" fn(*mut bindings::shash_desc, *mut core::ffi::c_void) -> c_int,
    import_core: unsafe extern "C" fn(*mut bindings::shash_desc, *const core::ffi::c_void) -> c_int,
}

// Per-algorithm sizes, mirroring crypto/sha256.c algs[] digestsize, block
// size, cra_ctxsize and descsize fields.
struct Sha256Sizes {
    digest: usize,
    block: usize,
    tfm_ctx: usize,
    desc_ctx: usize,
}

fn build_alg(
    module: &ThisModule,
    ops: Sha256Ops,
    sizes: Sha256Sizes,
    name: &core::ffi::CStr,
    driver_name: &core::ffi::CStr,
) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.init = Some(ops.init);
    alg.update = Some(sha256_update);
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
        (*halg).statesize = SHA256_SHASH_STATE_SIZE as c_uint;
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

struct Sha256Shash {
    sha224: KBox<bindings::shash_alg>,
    sha256: KBox<bindings::shash_alg>,
    hmac_sha224: KBox<bindings::shash_alg>,
    hmac_sha256: KBox<bindings::shash_alg>,
}

// SAFETY: each pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointers; only drop unregisters them.
unsafe impl Send for Sha256Shash {}
// SAFETY: after registration only the crypto core mutates the algs; drop is
// the sole unregister path.
unsafe impl Sync for Sha256Shash {}

impl kernel::Module for Sha256Shash {
    fn init(module: &'static ThisModule) -> Result<Self> {
        let mut sha224 = build_alg(
            module,
            Sha256Ops {
                init: sha224_init,
                final_: sha224_final,
                digest: sha224_digest,
                setkey: None,
                export: sha224_export,
                import: sha224_import,
                export_core: sha224_export_core,
                import_core: sha224_import_core,
            },
            Sha256Sizes {
                digest: bindings::SHA224_DIGEST_SIZE as usize,
                block: bindings::SHA224_BLOCK_SIZE as usize,
                tfm_ctx: 0,
                desc_ctx: core::mem::size_of::<bindings::sha224_ctx>(),
            },
            c"sha224",
            c"sha224-lib",
        )?;
        let mut sha256 = build_alg(
            module,
            Sha256Ops {
                init: sha256_init,
                final_: sha256_final,
                digest: sha256_digest,
                setkey: None,
                export: sha256_export,
                import: sha256_import,
                export_core: sha256_export_core,
                import_core: sha256_import_core,
            },
            Sha256Sizes {
                digest: bindings::SHA256_DIGEST_SIZE as usize,
                block: bindings::SHA256_BLOCK_SIZE as usize,
                tfm_ctx: 0,
                desc_ctx: core::mem::size_of::<bindings::sha256_ctx>(),
            },
            c"sha256",
            c"sha256-lib",
        )?;
        let mut hmac_sha224 = build_alg(
            module,
            Sha256Ops {
                init: hmac_sha224_init,
                final_: hmac_sha224_final,
                digest: hmac_sha224_digest,
                setkey: Some(hmac_sha224_setkey),
                export: hmac_sha224_export,
                import: hmac_sha224_import,
                export_core: hmac_sha224_export_core,
                import_core: hmac_sha224_import_core,
            },
            Sha256Sizes {
                digest: bindings::SHA224_DIGEST_SIZE as usize,
                block: bindings::SHA224_BLOCK_SIZE as usize,
                tfm_ctx: core::mem::size_of::<bindings::hmac_sha224_key>(),
                desc_ctx: core::mem::size_of::<bindings::hmac_sha224_ctx>(),
            },
            c"hmac(sha224)",
            c"hmac-sha224-lib",
        )?;
        let mut hmac_sha256 = build_alg(
            module,
            Sha256Ops {
                init: hmac_sha256_init,
                final_: hmac_sha256_final,
                digest: hmac_sha256_digest,
                setkey: Some(hmac_sha256_setkey),
                export: hmac_sha256_export,
                import: hmac_sha256_import,
                export_core: hmac_sha256_export_core,
                import_core: hmac_sha256_import_core,
            },
            Sha256Sizes {
                digest: bindings::SHA256_DIGEST_SIZE as usize,
                block: bindings::SHA256_BLOCK_SIZE as usize,
                tfm_ctx: core::mem::size_of::<bindings::hmac_sha256_key>(),
                desc_ctx: core::mem::size_of::<bindings::hmac_sha256_ctx>(),
            },
            c"hmac(sha256)",
            c"hmac-sha256-lib",
        )?;

        // SAFETY: register and unregister use the same stable heap
        // addresses.  The order mirrors crypto_register_shashes(algs, 4)
        // (crypto/sha256.c:381-384); on partial failure unregister the ones
        // already registered, mirroring the C rollback.
        let ret = unsafe { bindings::crypto_register_shash(&mut *sha224) };
        if ret != 0 {
            return Err(Error::from_errno(ret));
        }
        let ret = unsafe { bindings::crypto_register_shash(&mut *sha256) };
        if ret != 0 {
            unsafe { bindings::crypto_unregister_shash(&mut *sha224) };
            return Err(Error::from_errno(ret));
        }
        let ret = unsafe { bindings::crypto_register_shash(&mut *hmac_sha224) };
        if ret != 0 {
            unsafe {
                bindings::crypto_unregister_shash(&mut *sha224);
                bindings::crypto_unregister_shash(&mut *sha256);
            }
            return Err(Error::from_errno(ret));
        }
        let ret = unsafe { bindings::crypto_register_shash(&mut *hmac_sha256) };
        if ret != 0 {
            unsafe {
                bindings::crypto_unregister_shash(&mut *sha224);
                bindings::crypto_unregister_shash(&mut *sha256);
                bindings::crypto_unregister_shash(&mut *hmac_sha224);
            }
            return Err(Error::from_errno(ret));
        }

        Ok(Self {
            sha224,
            sha256,
            hmac_sha224,
            hmac_sha256,
        })
    }
}

impl Drop for Sha256Shash {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe {
            bindings::crypto_unregister_shash(&mut *self.sha224);
            bindings::crypto_unregister_shash(&mut *self.sha256);
            bindings::crypto_unregister_shash(&mut *self.hmac_sha224);
            bindings::crypto_unregister_shash(&mut *self.hmac_sha256);
        }
    }
}
