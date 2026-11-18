// SPDX-License-Identifier: GPL-2.0

//! BLAKE2b shash module crate for RFC-004.  Registers the "blake2b-160",
//! "blake2b-256", "blake2b-384" and "blake2b-512" shashes (drivers
//! "blake2b-160-lib" and so on), mirroring crypto/blake2b.c
//! (crypto_blake2b_* at :17-62, BLAKE2B_ALG at :64-81, MODULE_ALIAS_CRYPTO
//! at :104-113), the RUST=n fallback.

use kernel::algo::blake2b;
use kernel::{bindings, prelude::*};

// BLAKE2B_BLOCK_SIZE and BLAKE2B_KEY_SIZE (include/crypto/blake2b.h).
const BLAKE2B_BLOCK_SIZE: usize = 128;
const BLAKE2B_KEY_SIZE: usize = 64;

// enum blake2b_lengths digest sizes (include/crypto/blake2b.h).
const BLAKE2B_160_DIGEST_SIZE: usize = 20;
const BLAKE2B_256_DIGEST_SIZE: usize = 32;
const BLAKE2B_384_DIGEST_SIZE: usize = 48;
const BLAKE2B_512_DIGEST_SIZE: usize = 64;

module! {
    type: Blake2bShash,
    name: "blake2b_shash",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for BLAKE2b (Rust)",
    license: "GPL",
    alias: [
        "blake2b-160",
        "crypto-blake2b-160",
        "blake2b-160-lib",
        "crypto-blake2b-160-lib",
        "blake2b-256",
        "crypto-blake2b-256",
        "blake2b-256-lib",
        "crypto-blake2b-256-lib",
        "blake2b-384",
        "crypto-blake2b-384",
        "blake2b-384-lib",
        "crypto-blake2b-384-lib",
        "blake2b-512",
        "crypto-blake2b-512",
        "blake2b-512-lib",
        "crypto-blake2b-512-lib",
    ],
}

// struct blake2b_tfm_ctx (crypto/blake2b.c:12-15).
#[repr(C)]
struct TfmCtx {
    keylen: c_uint,
    key: [u8; BLAKE2B_KEY_SIZE],
}

unsafe extern "C" fn blake2b_setkey(
    tfm: *mut bindings::crypto_shash,
    key: *const u8,
    keylen: c_uint,
) -> c_int {
    // crypto_blake2b_setkey (crypto/blake2b.c:18-26).
    if keylen as usize > BLAKE2B_KEY_SIZE {
        return EINVAL.to_errno();
    }
    // SAFETY: tfm owns the tfm ctx allocated by the crypto core.
    let tctx = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<TfmCtx>();
    if keylen > 0 {
        // SAFETY: key holds keylen readable bytes; a zero keylen skips the
        // copy, mirroring the C memcpy(tctx->key, key, keylen).
        let key = unsafe { core::slice::from_raw_parts(key, keylen as usize) };
        unsafe { (&mut (*tctx).key)[..key.len()].copy_from_slice(key) };
    }
    unsafe { (*tctx).keylen = keylen };
    0
}

unsafe extern "C" fn blake2b_init(desc: *mut bindings::shash_desc) -> c_int {
    // crypto_blake2b_init (crypto/blake2b.c:29-39).
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx allocated by the crypto core.
    let tctx = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<TfmCtx>();
    // SAFETY: tfm is a valid shash transform for this operation.
    let digestsize = unsafe { bindings::crypto_shash_digestsize(tfm) } as usize;
    let keylen = unsafe { (*tctx).keylen } as usize;
    let key = unsafe { core::slice::from_raw_parts((&(*tctx).key).as_ptr(), keylen) };
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::blake2b_ctx>();
    // SAFETY: the ctx memory is valid for a full blake2b_ctx.
    blake2b::blake2b_init_key(unsafe { &mut *ctx }, digestsize, key);
    0
}

unsafe extern "C" fn blake2b_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    // crypto_blake2b_update (crypto/blake2b.c:41-47).
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::blake2b_ctx>();
    // The crypto core reaches update with data=NULL and len=0 through the
    // default finup on the crypto_shash_final() path (shash_default_finup,
    // crypto/shash.c:89-96); from_raw_parts forbids a NULL pointer even for
    // a zero length, so take the empty slice without touching data (same as
    // rmd160.rs:213-218 and the xxhash64_shash.rs:51-56 comment).
    let input = if len == 0 {
        &[]
    } else {
        // SAFETY: data holds len readable bytes per the C ABI.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    blake2b::blake2b_update(unsafe { &mut *ctx }, input);
    0
}

unsafe extern "C" fn blake2b_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // crypto_blake2b_final (crypto/blake2b.c:49-53).
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::blake2b_ctx>();
    let ctx = unsafe { &mut *ctx };
    let outlen = ctx.outlen as usize;
    // SAFETY: out holds outlen writable bytes; the crypto core sizes the
    // result buffer by the algorithm digestsize, which equals ctx.outlen.
    let out = unsafe { core::slice::from_raw_parts_mut(out, outlen) };
    blake2b::blake2b_final(ctx, out);
    0
}

unsafe extern "C" fn blake2b_digest(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // crypto_blake2b_digest (crypto/blake2b.c:55-63):
    // blake2b(tctx->key, tctx->keylen, data, len, out, digestsize).
    let tfm = unsafe { (*desc).tfm };
    // SAFETY: tfm owns the tfm ctx allocated by the crypto core.
    let tctx = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<TfmCtx>();
    // SAFETY: tfm is a valid shash transform for this operation.
    let digestsize = unsafe { bindings::crypto_shash_digestsize(tfm) } as usize;
    let keylen = unsafe { (*tctx).keylen } as usize;
    let key = unsafe { core::slice::from_raw_parts((&(*tctx).key).as_ptr(), keylen) };
    // Same NULL+0 path as update; the digest must still hash the empty
    // message, so substitute the empty slice instead of returning early.
    let input = if len == 0 {
        &[]
    } else {
        // SAFETY: data holds len readable bytes per the C ABI.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    // SAFETY: out holds digestsize writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, digestsize) };
    blake2b::blake2b(key, input, digestsize, out);
    0
}

// One KBox per registered algorithm; the crypto core keeps the heap address
// stable for the lifetime of the module.  Fields mirror BLAKE2B_ALG
// (crypto/blake2b.c:64-81) for one digest size.
fn build_alg(
    module: &ThisModule,
    name: &[u8],
    driver_name: &[u8],
    digestsize: usize,
) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.init = Some(blake2b_init);
    alg.update = Some(blake2b_update);
    alg.final_ = Some(blake2b_final);
    alg.digest = Some(blake2b_digest);
    alg.setkey = Some(blake2b_setkey);
    alg.descsize = core::mem::size_of::<bindings::blake2b_ctx>() as c_uint;
    // SAFETY: shash_alg_halg returns the common hash part of alg.
    let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
    unsafe {
        (*halg).digestsize = digestsize as c_uint;
        (*halg).base.cra_priority = 300;
        (*halg).base.cra_flags = bindings::CRYPTO_ALG_OPTIONAL_KEY;
        (*halg).base.cra_blocksize = BLAKE2B_BLOCK_SIZE as c_uint;
        (*halg).base.cra_ctxsize = core::mem::size_of::<TfmCtx>() as c_uint;
        // module.as_ptr() is NULL when builtin; the crypto core tolerates
        // NULL, and a builtin module cannot unload.
        (*halg).base.cra_module = module.as_ptr();
        bindings::shash_set_name(&mut (*halg).base, name.as_ptr().cast());
        bindings::shash_set_driver_name(&mut (*halg).base, driver_name.as_ptr().cast());
    }
    Ok(alg)
}

struct Blake2bShash {
    algs: [KBox<bindings::shash_alg>; 4],
}

// SAFETY: each pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointers; only drop unregisters them.
unsafe impl Send for Blake2bShash {}
// SAFETY: after registration only the crypto core mutates the algs; drop is the
// sole unregister path.
unsafe impl Sync for Blake2bShash {}

impl kernel::Module for Blake2bShash {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // Same order and parameters as the C algs[] table (crypto/blake2b.c:82-87).
        let a160 = build_alg(
            module,
            b"blake2b-160\0",
            b"blake2b-160-lib\0",
            BLAKE2B_160_DIGEST_SIZE,
        )?;
        let a256 = build_alg(
            module,
            b"blake2b-256\0",
            b"blake2b-256-lib\0",
            BLAKE2B_256_DIGEST_SIZE,
        )?;
        let a384 = build_alg(
            module,
            b"blake2b-384\0",
            b"blake2b-384-lib\0",
            BLAKE2B_384_DIGEST_SIZE,
        )?;
        let a512 = build_alg(
            module,
            b"blake2b-512\0",
            b"blake2b-512-lib\0",
            BLAKE2B_512_DIGEST_SIZE,
        )?;
        let mut algs = [a160, a256, a384, a512];
        // SAFETY: register and unregister use the same stable heap addresses.
        // On partial failure unregister the ones already in, mirroring the C
        // crypto_register_shashes() rollback.
        for (i, alg) in algs.iter_mut().enumerate() {
            let ret = unsafe { bindings::crypto_register_shash(&mut **alg) };
            if ret != 0 {
                for prev in &mut algs[..i] {
                    unsafe { bindings::crypto_unregister_shash(&mut **prev) };
                }
                return Err(Error::from_errno(ret));
            }
        }
        Ok(Self { algs })
    }
}

impl Drop for Blake2bShash {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        for alg in &mut self.algs {
            unsafe { bindings::crypto_unregister_shash(&mut **alg) };
        }
    }
}
