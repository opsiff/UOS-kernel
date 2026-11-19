// SPDX-License-Identifier: GPL-2.0

//! MD5 and HMAC-MD5 shash module crate for RFC-004.  Registers the "md5"
//! and "hmac(md5)" shashes (drivers "md5-lib" and "hmac-md5-lib"),
//! mirroring crypto/md5.c (crypto_md5_* at :63-107, crypto_hmac_md5_* at
//! :112-169, algs[] at :171-209,
//! MODULE_ALIAS_CRYPTO at :227-230), the RUST=n fallback.

use kernel::algo::md5;
use kernel::{bindings, prelude::*};

// MD5_DIGEST_SIZE and MD5_BLOCK_SIZE (include/crypto/md5.h:5-7).
const MD5_DIGEST_SIZE: usize = 16;
const MD5_BLOCK_SIZE: usize = 64;
// MD5_SHASH_STATE_SIZE (crypto/md5.c:19): the whole ctx plus the partial
// byte, what export/import serialize.
const MD5_SHASH_STATE_SIZE: usize = core::mem::size_of::<bindings::md5_ctx>() + 1;

module! {
    type: Md5Shash,
    name: "md5_shash",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for MD5 and HMAC-MD5 (Rust)",
    license: "GPL",
    alias: [
        "md5",
        "crypto-md5",
        "md5-lib",
        "crypto-md5-lib",
        "hmac(md5)",
        "crypto-hmac(md5)",
        "hmac-md5-lib",
        "crypto-hmac-md5-lib",
    ],
}

// crypto_md5_init (crypto/md5.c:63-67).
unsafe extern "C" fn md5_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::md5_ctx>();
    // SAFETY: the ctx memory is valid for a full md5_ctx.
    md5::md5_init(unsafe { &mut *ctx });
    0
}

// crypto_md5_update (crypto/md5.c:69-74).
unsafe extern "C" fn md5_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::md5_ctx>();
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: len is non-zero, so the caller handed in a buffer of at
        // least len bytes at data; a zero len skips the read like the C.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    // SAFETY: the ctx memory is valid for a full md5_ctx.
    md5::md5_update(unsafe { &mut *ctx }, data);
    0
}

// crypto_md5_final (crypto/md5.c:76-80).
unsafe extern "C" fn md5_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::md5_ctx>();
    // SAFETY: out holds MD5_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, MD5_DIGEST_SIZE) };
    // SAFETY: the ctx memory is valid for a full md5_ctx.
    md5::md5_final(unsafe { &mut *ctx }, out);
    0
}

// crypto_md5_digest (crypto/md5.c:82-86): the one-shot md5().
unsafe extern "C" fn md5_digest(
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
    // SAFETY: out holds MD5_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, MD5_DIGEST_SIZE) };
    md5::md5(data, out);
    0
}

// __crypto_md5_export (crypto/md5.c:25-37): the shash state format is the
// ctx with a block-aligned bytecount plus the partial byte appended.
unsafe fn export_ctx(ctx: &bindings::md5_ctx, out: *mut core::ffi::c_void) -> c_int {
    let dst = out.cast::<u8>();
    let size = core::mem::size_of::<bindings::md5_ctx>();
    let partial = (ctx.bytecount % MD5_BLOCK_SIZE as u64) as u8;
    // SAFETY: dst holds statesize (size + 1) writable bytes per the C ABI;
    // the copy reads exactly size bytes from ctx.
    unsafe {
        core::ptr::copy_nonoverlapping((ctx as *const bindings::md5_ctx).cast::<u8>(), dst, size);
        // ctx.bytecount -= partial before the copy (C :31-32): patch the
        // field in place.  The crypto core hands out through untyped
        // buffers with no alignment promise (it can sit in a u8 array), so
        // the write must not assume 8-byte alignment, unlike the C memcpy.
        dst.add(core::mem::offset_of!(bindings::md5_ctx, bytecount))
            .cast::<u64>()
            .write_unaligned(ctx.bytecount.wrapping_sub(u64::from(partial)));
        dst.add(size).write(partial);
    }
    0
}

// __crypto_md5_import (crypto/md5.c:39-47).
unsafe fn import_ctx(ctx: *mut bindings::md5_ctx, in_: *const core::ffi::c_void) -> c_int {
    let src = in_.cast::<u8>();
    let dst = ctx.cast::<u8>();
    let size = core::mem::size_of::<bindings::md5_ctx>();
    // SAFETY: src holds statesize readable bytes and dst the desc ctx
    // writable bytes per the C ABI.
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, size);
        // ctx->bytecount += *p (C :42).
        (*ctx).bytecount = (*ctx).bytecount.wrapping_add(u64::from(*src.add(size)));
    }
    0
}

// crypto_md5_export (crypto/md5.c:89-93).
unsafe extern "C" fn md5_export(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::md5_ctx>();
    // SAFETY: the ctx memory is valid for a full md5_ctx.
    unsafe { export_ctx(&*ctx, out) }
}

// crypto_md5_import (crypto/md5.c:94-98).
unsafe extern "C" fn md5_import(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::md5_ctx>();
    unsafe { import_ctx(ctx, in_) }
}

// __crypto_md5_export_core (crypto/md5.c:49-53): only the state and the
// bytecount, up to offsetof(struct md5_ctx, buf).
unsafe fn export_core(ctx: &bindings::md5_ctx, out: *mut core::ffi::c_void) -> c_int {
    let size = core::mem::offset_of!(bindings::md5_ctx, buf);
    // SAFETY: out holds at least size writable bytes per the C ABI; the
    // copy reads exactly size bytes from ctx.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (ctx as *const bindings::md5_ctx).cast::<u8>(),
            out.cast::<u8>(),
            size,
        );
    }
    0
}

// __crypto_md5_import_core (crypto/md5.c:55-61).
unsafe fn import_core(ctx: *mut bindings::md5_ctx, in_: *const core::ffi::c_void) -> c_int {
    let size = core::mem::offset_of!(bindings::md5_ctx, buf);
    // SAFETY: in_ holds size readable bytes and ctx the desc ctx writable
    // bytes per the C ABI.
    unsafe {
        core::ptr::copy_nonoverlapping(in_.cast::<u8>(), ctx.cast::<u8>(), size);
    }
    0
}

// crypto_md5_export_core (crypto/md5.c:99-103).
unsafe extern "C" fn md5_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::md5_ctx>();
    // SAFETY: the ctx memory is valid for a full md5_ctx.
    unsafe { export_core(&*ctx, out) }
}

// crypto_md5_import_core (crypto/md5.c:104-108).
unsafe extern "C" fn md5_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::md5_ctx>();
    unsafe { import_core(ctx, in_) }
}

// crypto_hmac_md5_setkey (crypto/md5.c:112-117).
unsafe extern "C" fn hmac_md5_setkey(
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
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_md5_key>();
    // SAFETY: the key memory is valid for a full hmac_md5_key.
    md5::hmac_md5_preparekey(unsafe { &mut *key }, raw_key);
    0
}

// crypto_hmac_md5_init (crypto/md5.c:119-123).
unsafe extern "C" fn hmac_md5_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_md5_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_md5_ctx>();
    // SAFETY: key was prepared by setkey; ctx memory is valid for a full
    // hmac_md5_ctx.
    md5::hmac_md5_init(unsafe { &mut *ctx }, unsafe { &*key });
    0
}

// crypto_hmac_md5_update (crypto/md5.c:125-130), the static inline
// hmac_md5_update on the embedded hash_ctx.
unsafe extern "C" fn hmac_md5_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_md5_ctx>();
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: len is non-zero, so the caller handed in a buffer of at
        // least len bytes at data; a zero len skips the read like the C.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    // SAFETY: the ctx memory is valid for a full hmac_md5_ctx.
    md5::hmac_md5_update(unsafe { &mut *ctx }, data);
    0
}

// crypto_hmac_md5_final (crypto/md5.c:132-137).
unsafe extern "C" fn hmac_md5_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_md5_ctx>();
    // SAFETY: out holds MD5_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, MD5_DIGEST_SIZE) };
    // SAFETY: the ctx memory is valid for a full hmac_md5_ctx.
    md5::hmac_md5_final(unsafe { &mut *ctx }, out);
    0
}

// crypto_hmac_md5_digest (crypto/md5.c:138-144): the one-shot hmac_md5().
unsafe extern "C" fn hmac_md5_digest(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_md5_key>();
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: len is non-zero, so the caller handed in a buffer of at
        // least len bytes at data; a zero len skips the read like the C.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    // SAFETY: out holds MD5_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, MD5_DIGEST_SIZE) };
    // SAFETY: key was prepared by setkey.
    md5::hmac_md5(unsafe { &*key }, data, out);
    0
}

// crypto_hmac_md5_export (crypto/md5.c:145-149): the embedded hash_ctx.
unsafe extern "C" fn hmac_md5_export(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_md5_ctx>();
    // SAFETY: the ctx memory is valid for a full hmac_md5_ctx.
    unsafe { export_ctx(&(*ctx).hash_ctx, out) }
}

// crypto_hmac_md5_import (crypto/md5.c:150-156): restore the ostate from
// the tfm key before importing the hash ctx.
unsafe extern "C" fn hmac_md5_import(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_md5_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_md5_ctx>();
    // SAFETY: key was prepared by setkey; ctx memory is valid for a full
    // hmac_md5_ctx.
    unsafe { (*ctx).ostate.h = (*key).ostate.h };
    unsafe { import_ctx(&raw mut (*ctx).hash_ctx, in_) }
}

// crypto_hmac_md5_export_core (crypto/md5.c:158-162).
unsafe extern "C" fn hmac_md5_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_md5_ctx>();
    // SAFETY: the ctx memory is valid for a full hmac_md5_ctx.
    unsafe { export_core(&(*ctx).hash_ctx, out) }
}

// crypto_hmac_md5_import_core (crypto/md5.c:163-169): restore the ostate
// from the tfm key before importing the hash ctx.
unsafe extern "C" fn hmac_md5_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc is a valid shash descriptor for this operation.
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by ctxsize.
    let key = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::hmac_md5_key>();
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::hmac_md5_ctx>();
    // SAFETY: key was prepared by setkey; ctx memory is valid for a full
    // hmac_md5_ctx.
    unsafe { (*ctx).ostate.h = (*key).ostate.h };
    unsafe { import_core(&raw mut (*ctx).hash_ctx, in_) }
}

// One KBox per registered algorithm; the crypto core keeps the heap address
// stable for the lifetime of the module.  Fields mirror crypto/md5.c algs[]
// (:171-189) for the plain md5 entry.
fn build_md5_alg(module: &ThisModule) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.init = Some(md5_init);
    alg.update = Some(md5_update);
    alg.final_ = Some(md5_final);
    alg.digest = Some(md5_digest);
    alg.export = Some(md5_export);
    alg.import = Some(md5_import);
    alg.export_core = Some(md5_export_core);
    alg.import_core = Some(md5_import_core);
    alg.descsize = core::mem::size_of::<bindings::md5_ctx>() as c_uint;
    // SAFETY: shash_alg_halg returns the common hash part of alg.
    let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
    unsafe {
        (*halg).digestsize = MD5_DIGEST_SIZE as c_uint;
        (*halg).statesize = MD5_SHASH_STATE_SIZE as c_uint;
        // cra_priority 300 and cra_blocksize 64 (crypto/md5.c:173-176);
        // cra_flags and cra_ctxsize stay zeroed like the C.
        (*halg).base.cra_priority = 300;
        (*halg).base.cra_blocksize = MD5_BLOCK_SIZE as c_uint;
        // module.as_ptr() is NULL when builtin; the crypto core tolerates
        // NULL, and a builtin module cannot unload.
        (*halg).base.cra_module = module.as_ptr();
        bindings::shash_set_name(&mut (*halg).base, c"md5".to_bytes_with_nul().as_ptr());
        bindings::shash_set_driver_name(&mut (*halg).base, c"md5-lib".as_ptr().cast());
    }
    Ok(alg)
}

// Fields mirror crypto/md5.c algs[] (:190-209) for the hmac(md5) entry.
fn build_hmac_alg(module: &ThisModule) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.setkey = Some(hmac_md5_setkey);
    alg.init = Some(hmac_md5_init);
    alg.update = Some(hmac_md5_update);
    alg.final_ = Some(hmac_md5_final);
    alg.digest = Some(hmac_md5_digest);
    alg.export = Some(hmac_md5_export);
    alg.import = Some(hmac_md5_import);
    alg.export_core = Some(hmac_md5_export_core);
    alg.import_core = Some(hmac_md5_import_core);
    alg.descsize = core::mem::size_of::<bindings::hmac_md5_ctx>() as c_uint;
    // SAFETY: shash_alg_halg returns the common hash part of alg.
    let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
    unsafe {
        (*halg).digestsize = MD5_DIGEST_SIZE as c_uint;
        (*halg).statesize = MD5_SHASH_STATE_SIZE as c_uint;
        // cra_priority 300, cra_blocksize 64 and cra_ctxsize
        // sizeof(struct hmac_md5_key) (crypto/md5.c:193-195).
        (*halg).base.cra_priority = 300;
        (*halg).base.cra_blocksize = MD5_BLOCK_SIZE as c_uint;
        (*halg).base.cra_ctxsize = core::mem::size_of::<bindings::hmac_md5_key>() as c_uint;
        // module.as_ptr() is NULL when builtin; the crypto core tolerates
        // NULL, and a builtin module cannot unload.
        (*halg).base.cra_module = module.as_ptr();
        bindings::shash_set_name(&mut (*halg).base, c"hmac(md5)".to_bytes_with_nul().as_ptr());
        bindings::shash_set_driver_name(&mut (*halg).base, c"hmac-md5-lib".as_ptr().cast());
    }
    Ok(alg)
}

struct Md5Shash {
    md5: KBox<bindings::shash_alg>,
    hmac: KBox<bindings::shash_alg>,
}

// SAFETY: each pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointers; only drop unregisters them.
unsafe impl Send for Md5Shash {}
// SAFETY: after registration only the crypto core mutates the algs; drop is the
// sole unregister path.
unsafe impl Sync for Md5Shash {}

impl kernel::Module for Md5Shash {
    fn init(module: &'static ThisModule) -> Result<Self> {
        let mut md5_alg = build_md5_alg(module)?;
        let mut hmac_alg = build_hmac_alg(module)?;
        // SAFETY: register and unregister use the same stable heap addresses.
        // The order mirrors crypto_register_shashes(algs, 2) (crypto/md5.c
        // :224-227); on partial failure unregister the first alg, mirroring
        // the C rollback.
        let ret = unsafe { bindings::crypto_register_shash(&mut *md5_alg) };
        if ret != 0 {
            return Err(Error::from_errno(ret));
        }
        let ret = unsafe { bindings::crypto_register_shash(&mut *hmac_alg) };
        if ret != 0 {
            unsafe { bindings::crypto_unregister_shash(&mut *md5_alg) };
            return Err(Error::from_errno(ret));
        }
        Ok(Self {
            md5: md5_alg,
            hmac: hmac_alg,
        })
    }
}

impl Drop for Md5Shash {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe {
            bindings::crypto_unregister_shash(&mut *self.md5);
            bindings::crypto_unregister_shash(&mut *self.hmac);
        }
    }
}
