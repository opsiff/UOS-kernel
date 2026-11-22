// SPDX-License-Identifier: GPL-2.0

//! Null Cryptographic Algorithms module crate (RFC-004 extension note,
//! L0258 ruling five). Registers the "digest_null" shash (driver
//! "digest_null-generic") and the "ecb(cipher_null)" skcipher (driver
//! "ecb-cipher_null", priority 100), mirroring crypto/crypto_null.c (shash
//! alg :60-74, skcipher alg :76-89, init and fini :94-118), the RUST=n
//! fallback. crypto_null.c carries no EXPORT_SYMBOL lines and no in-tree C
//! consumer calls its functions, so strategy B replaces the whole
//! registration in Rust and the C object is simply not built when
//! CONFIG_CRYPTO_NULL_RUST is set (crypto/Makefile:74). Both null
//! algorithms pass their data through unchanged: digest_null hashes
//! nothing (digestsize 0), and the null cipher is the identity.

use kernel::{bindings, prelude::*};

module! {
    type: CryptoNull,
    name: "crypto_null",
    authors: ["Rust for Linux Contributors"],
    description: "Null Cryptographic Algorithms (Rust)",
    license: "GPL",
    alias: [
        "digest_null",
        "crypto-digest_null",
        "ecb(cipher_null)",
        "crypto-ecb(cipher_null)",
    ],
}

// null_init (crypto/crypto_null.c:23-26).
unsafe extern "C" fn null_init(_desc: *mut bindings::shash_desc) -> c_int {
    0
}

// null_update (crypto/crypto_null.c:28-32): the null digest absorbs any
// amount of data without keeping state.
unsafe extern "C" fn null_update(
    _desc: *mut bindings::shash_desc,
    _data: *const u8,
    _len: c_uint,
) -> c_int {
    0
}

// null_final (crypto/crypto_null.c:34-37): the null digest has no output.
unsafe extern "C" fn null_final(_desc: *mut bindings::shash_desc, _out: *mut u8) -> c_int {
    0
}

// null_digest (crypto/crypto_null.c:39-43), shared by the finup and digest
// callbacks like the C.
unsafe extern "C" fn null_digest(
    _desc: *mut bindings::shash_desc,
    _data: *const u8,
    _len: c_uint,
    _out: *mut u8,
) -> c_int {
    0
}

// null_hash_setkey (crypto/crypto_null.c:45-47): the null digest accepts
// any key and stores nothing.
unsafe extern "C" fn null_hash_setkey(
    _tfm: *mut bindings::crypto_shash,
    _key: *const u8,
    _keylen: c_uint,
) -> c_int {
    0
}

// null_skcipher_setkey (crypto/crypto_null.c:49-51).
unsafe extern "C" fn null_skcipher_setkey(
    _tfm: *mut bindings::crypto_skcipher,
    _key: *const u8,
    _keylen: c_uint,
) -> c_int {
    0
}

// null_skcipher_crypt (crypto/crypto_null.c:53-58): the null cipher is the
// identity; when the caller hands different source and destination
// scatterlists, copy the cryptlen bytes, exactly like the C.
unsafe extern "C" fn null_skcipher_crypt(req: *mut bindings::skcipher_request) -> c_int {
    // SAFETY: req is owned by this operation; src, dst and cryptlen are
    // only read here.
    let req = unsafe { &*req };
    if req.src != req.dst {
        // SAFETY: src and dst each hold cryptlen readable and writable
        // bytes per the skcipher request contract (include/crypto/skcipher.h
        // struct skcipher_request), the same contract memcpy_sglist copies
        // under (crypto/scatterwalk.c:90-112); cryptlen and the nbytes
        // parameter share the unsigned int type, so no cast is needed.
        unsafe { bindings::memcpy_sglist(req.dst, req.src, req.cryptlen) };
    }
    0
}

// Fields mirror the digest_null initializer (crypto/crypto_null.c:60-74).
fn build_shash_alg(module: &ThisModule) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: zeroing yields a valid shash_alg; every field the crypto core
    // reads is set below, matching the C initializer.
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.setkey = Some(null_hash_setkey);
    alg.init = Some(null_init);
    alg.update = Some(null_update);
    alg.finup = Some(null_digest);
    alg.digest = Some(null_digest);
    alg.final_ = Some(null_final);
    // SAFETY: shash_alg_halg returns the common hash part of alg.
    let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
    // SAFETY: halg is the common hash part of the unregistered alg; writing
    // its fields before registration mirrors the C initializer and races
    // with nothing.
    unsafe {
        (*halg).digestsize = bindings::NULL_DIGEST_SIZE as c_uint;
        (*halg).base.cra_blocksize = bindings::NULL_BLOCK_SIZE as c_uint;
        // descsize, statesize, cra_priority and cra_ctxsize stay zeroed
        // like the C, which sets none of them, and so do the export and
        // import callbacks.
        // module.as_ptr() is NULL when builtin (macros/module.rs:521); the
        // crypto core tolerates NULL (crypto/algapi.c:25-34), and a builtin
        // module cannot unload.
        (*halg).base.cra_module = module.as_ptr();
        bindings::shash_set_name(
            &mut (*halg).base,
            c"digest_null".to_bytes_with_nul().as_ptr(),
        );
        bindings::shash_set_driver_name(&mut (*halg).base, c"digest_null-generic".as_ptr().cast());
    }
    Ok(alg)
}

// Fields mirror the skcipher_null initializer (crypto/crypto_null.c:76-89).
fn build_skcipher_alg(module: &ThisModule) -> Result<KBox<bindings::skcipher_alg>> {
    // SAFETY: zeroing yields a valid skcipher_alg; every field the crypto
    // core reads is set below, matching the C initializer.
    let z = unsafe { core::mem::zeroed::<bindings::skcipher_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.setkey = Some(null_skcipher_setkey);
    alg.encrypt = Some(null_skcipher_crypt);
    alg.decrypt = Some(null_skcipher_crypt);
    // SAFETY: __bindgen_anon_1 is bindgen's anonymous union; co is the
    // named skcipher_alg_common member with the same layout as the
    // anonymous SKCIPHER_ALG_COMMON struct, so writing it before
    // registration matches the C flat initializer.
    unsafe {
        alg.__bindgen_anon_1.co.min_keysize = bindings::NULL_KEY_SIZE as c_uint;
        alg.__bindgen_anon_1.co.max_keysize = bindings::NULL_KEY_SIZE as c_uint;
        alg.__bindgen_anon_1.co.ivsize = bindings::NULL_IV_SIZE as c_uint;
        // chunksize, statesize, walksize and cra_ctxsize stay zeroed like
        // the C, which sets only cra_ctxsize = 0 explicitly.
        alg.__bindgen_anon_1.co.base.cra_priority = 100;
        alg.__bindgen_anon_1.co.base.cra_blocksize = bindings::NULL_BLOCK_SIZE as c_uint;
        alg.__bindgen_anon_1.co.base.cra_module = module.as_ptr();
        bindings::shash_set_name(
            &mut alg.__bindgen_anon_1.co.base,
            c"ecb(cipher_null)".to_bytes_with_nul().as_ptr(),
        );
        bindings::shash_set_driver_name(
            &mut alg.__bindgen_anon_1.co.base,
            c"ecb-cipher_null".as_ptr().cast(),
        );
    }
    Ok(alg)
}

struct CryptoNull {
    shash: KBox<bindings::shash_alg>,
    skcipher: KBox<bindings::skcipher_alg>,
}

// SAFETY: each pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointers; only drop unregisters them.
unsafe impl Send for CryptoNull {}
// SAFETY: after registration only the crypto core mutates the algs; drop is
// the sole unregister path.
unsafe impl Sync for CryptoNull {}

impl kernel::Module for CryptoNull {
    fn init(module: &'static ThisModule) -> Result<Self> {
        let mut shash = build_shash_alg(module)?;
        let mut skcipher = build_skcipher_alg(module)?;

        // SAFETY: register and unregister use the same stable heap
        // addresses. The order mirrors crypto_null_mod_init
        // (crypto/crypto_null.c:94-112); on partial failure unregister the
        // one already registered, mirroring the C rollback.
        let ret = unsafe { bindings::crypto_register_shash(&mut *shash) };
        if ret != 0 {
            return Err(Error::from_errno(ret));
        }
        let ret = unsafe { bindings::crypto_register_skcipher(&mut *skcipher) };
        if ret != 0 {
            unsafe {
                bindings::crypto_unregister_shash(&mut *shash);
            }
            return Err(Error::from_errno(ret));
        }

        Ok(Self { shash, skcipher })
    }
}

impl Drop for CryptoNull {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit; the order
        // mirrors crypto_null_mod_fini (crypto/crypto_null.c:114-118).
        unsafe {
            bindings::crypto_unregister_shash(&mut *self.shash);
            bindings::crypto_unregister_skcipher(&mut *self.skcipher);
        }
    }
}
