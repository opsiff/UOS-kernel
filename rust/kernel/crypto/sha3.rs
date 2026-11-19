// SPDX-License-Identifier: GPL-2.0

//! SHA-3 shash module crate for RFC-004.  Registers the "sha3-224",
//! "sha3-256", "sha3-384" and "sha3-512" shashes (drivers "sha3-224-lib",
//! "sha3-256-lib", "sha3-384-lib", "sha3-512-lib"), mirroring crypto/sha3.c
//! (crypto_sha3_* at :10-82, algs[] at :83-131, MODULE_ALIAS_CRYPTO at
//! :160-167), the RUST=n fallback.

use kernel::algo::sha3;
use kernel::{bindings, prelude::*};

const SHA3_224_DIGEST_SIZE: usize = 28;
const SHA3_224_BLOCK_SIZE: usize = 144;
const SHA3_256_DIGEST_SIZE: usize = 32;
const SHA3_256_BLOCK_SIZE: usize = 136;
const SHA3_384_DIGEST_SIZE: usize = 48;
const SHA3_384_BLOCK_SIZE: usize = 104;
const SHA3_512_DIGEST_SIZE: usize = 64;
const SHA3_512_BLOCK_SIZE: usize = 72;

module! {
    type: Sha3Shash,
    name: "sha3_shash",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for SHA-3 (Rust)",
    license: "GPL",
    alias: [
        "sha3-224",
        "crypto-sha3-224",
        "sha3-224-lib",
        "crypto-sha3-224-lib",
        "sha3-256",
        "crypto-sha3-256",
        "sha3-256-lib",
        "crypto-sha3-256-lib",
        "sha3-384",
        "crypto-sha3-384",
        "sha3-384-lib",
        "crypto-sha3-384-lib",
        "sha3-512",
        "crypto-sha3-512",
        "sha3-512-lib",
        "crypto-sha3-512-lib",
    ],
}

// crypto_sha3_224_init (crypto/sha3.c:10-14).
unsafe extern "C" fn sha3_224_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha3_ctx>();
    // SAFETY: the ctx memory is valid for a full sha3_ctx.
    sha3::init_ctx(
        unsafe { &mut *ctx },
        SHA3_224_DIGEST_SIZE as u8,
        SHA3_224_BLOCK_SIZE as u8,
    );
    0
}

// crypto_sha3_256_init (crypto/sha3.c:16-20).
unsafe extern "C" fn sha3_256_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha3_ctx>();
    // SAFETY: the ctx memory is valid for a full sha3_ctx.
    sha3::init_ctx(
        unsafe { &mut *ctx },
        SHA3_256_DIGEST_SIZE as u8,
        SHA3_256_BLOCK_SIZE as u8,
    );
    0
}

// crypto_sha3_384_init (crypto/sha3.c:22-26).
unsafe extern "C" fn sha3_384_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha3_ctx>();
    // SAFETY: the ctx memory is valid for a full sha3_ctx.
    sha3::init_ctx(
        unsafe { &mut *ctx },
        SHA3_384_DIGEST_SIZE as u8,
        SHA3_384_BLOCK_SIZE as u8,
    );
    0
}

// crypto_sha3_512_init (crypto/sha3.c:28-32).
unsafe extern "C" fn sha3_512_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha3_ctx>();
    // SAFETY: the ctx memory is valid for a full sha3_ctx.
    sha3::init_ctx(
        unsafe { &mut *ctx },
        SHA3_512_DIGEST_SIZE as u8,
        SHA3_512_BLOCK_SIZE as u8,
    );
    0
}

// crypto_sha3_update (crypto/sha3.c:34-39): the header inline sha3_update
// forwards to __sha3_update on the embedded ctx.
unsafe extern "C" fn sha3_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha3_ctx>();
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: len is non-zero, so the caller handed in a buffer of at
        // least len bytes at data; a zero len skips the read like the C.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    // SAFETY: the ctx memory is valid for a full sha3_ctx; update touches
    // only the embedded __sha3_ctx.
    sha3::sha3_update(unsafe { &mut (*ctx).ctx }, data);
    0
}

// crypto_sha3_final (crypto/sha3.c:41-45).
unsafe extern "C" fn sha3_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha3_ctx>();
    // SAFETY: the ctx memory is valid for a full sha3_ctx; digest_size is
    // the size init stored, which the crypto core sized out by.
    let digest_size = unsafe { (*ctx).ctx.digest_size } as usize;
    // SAFETY: out holds digest_size writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, digest_size) };
    // SAFETY: the ctx memory is valid for a full sha3_ctx.
    sha3::sha3_final(unsafe { &mut *ctx }, out);
    0
}

// crypto_sha3_224_digest (crypto/sha3.c:47-52): the one-shot sha3_224().
unsafe extern "C" fn sha3_224_digest(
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
    // SAFETY: out holds SHA3_224_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, SHA3_224_DIGEST_SIZE) };
    sha3::sha3_224(data, out);
    0
}

// crypto_sha3_256_digest (crypto/sha3.c:53-58): the one-shot sha3_256().
unsafe extern "C" fn sha3_256_digest(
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
    // SAFETY: out holds SHA3_256_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, SHA3_256_DIGEST_SIZE) };
    sha3::sha3_256(data, out);
    0
}

// crypto_sha3_384_digest (crypto/sha3.c:59-64): the one-shot sha3_384().
unsafe extern "C" fn sha3_384_digest(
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
    // SAFETY: out holds SHA3_384_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, SHA3_384_DIGEST_SIZE) };
    sha3::sha3_384(data, out);
    0
}

// crypto_sha3_512_digest (crypto/sha3.c:65-70): the one-shot sha3_512().
unsafe extern "C" fn sha3_512_digest(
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
    // SAFETY: out holds SHA3_512_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, SHA3_512_DIGEST_SIZE) };
    sha3::sha3_512(data, out);
    0
}

// crypto_sha3_export_core (crypto/sha3.c:72-76): memcpy of the whole ctx.
unsafe extern "C" fn sha3_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha3_ctx>();
    // SAFETY: out holds sizeof(struct sha3_ctx) writable bytes per the C
    // ABI; the copy reads exactly that many bytes from ctx.
    unsafe {
        core::ptr::copy_nonoverlapping(
            ctx.cast::<u8>(),
            out.cast::<u8>(),
            core::mem::size_of::<bindings::sha3_ctx>(),
        );
    }
    0
}

// crypto_sha3_import_core (crypto/sha3.c:78-82).
unsafe extern "C" fn sha3_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sha3_ctx>();
    // SAFETY: in_ holds sizeof(struct sha3_ctx) readable bytes and ctx the
    // desc ctx writable bytes per the C ABI.
    unsafe {
        core::ptr::copy_nonoverlapping(
            in_.cast::<u8>(),
            ctx.cast::<u8>(),
            core::mem::size_of::<bindings::sha3_ctx>(),
        );
    }
    0
}

// Fields mirror crypto/sha3.c algs[] (:83-131): four entries sharing the
// update, final and the two export_core/import_core callbacks, differing in
// the init, digest, sizes, names and block size.
fn build_alg(
    module: &ThisModule,
    init: unsafe extern "C" fn(*mut bindings::shash_desc) -> c_int,
    digest: unsafe extern "C" fn(*mut bindings::shash_desc, *const u8, c_uint, *mut u8) -> c_int,
    digest_size: usize,
    block_size: usize,
    name: &core::ffi::CStr,
    driver_name: &core::ffi::CStr,
) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.init = Some(init);
    alg.update = Some(sha3_update);
    alg.final_ = Some(sha3_final);
    alg.digest = Some(digest);
    alg.export_core = Some(sha3_export_core);
    alg.import_core = Some(sha3_import_core);
    alg.descsize = core::mem::size_of::<bindings::sha3_ctx>() as c_uint;
    // SAFETY: shash_alg_halg returns the common hash part of alg.
    let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
    unsafe {
        (*halg).digestsize = digest_size as c_uint;
        // statesize, cra_priority and cra_ctxsize stay zeroed, like the C
        // (no export or import, no priority in algs[]).
        (*halg).base.cra_blocksize = block_size as c_uint;
        // module.as_ptr() is NULL when builtin; the crypto core tolerates
        // NULL, and a builtin module cannot unload.
        (*halg).base.cra_module = module.as_ptr();
        bindings::shash_set_name(&mut (*halg).base, name.to_bytes_with_nul().as_ptr());
        bindings::shash_set_driver_name(&mut (*halg).base, driver_name.as_ptr().cast());
    }
    Ok(alg)
}

struct Sha3Shash {
    sha3_224: KBox<bindings::shash_alg>,
    sha3_256: KBox<bindings::shash_alg>,
    sha3_384: KBox<bindings::shash_alg>,
    sha3_512: KBox<bindings::shash_alg>,
}

// SAFETY: each pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointers; only drop unregisters them.
unsafe impl Send for Sha3Shash {}
// SAFETY: after registration only the crypto core mutates the algs; drop is the
// sole unregister path.
unsafe impl Sync for Sha3Shash {}

impl kernel::Module for Sha3Shash {
    fn init(module: &'static ThisModule) -> Result<Self> {
        let mut sha3_224 = build_alg(
            module,
            sha3_224_init,
            sha3_224_digest,
            SHA3_224_DIGEST_SIZE,
            SHA3_224_BLOCK_SIZE,
            c"sha3-224",
            c"sha3-224-lib",
        )?;
        let mut sha3_256 = build_alg(
            module,
            sha3_256_init,
            sha3_256_digest,
            SHA3_256_DIGEST_SIZE,
            SHA3_256_BLOCK_SIZE,
            c"sha3-256",
            c"sha3-256-lib",
        )?;
        let mut sha3_384 = build_alg(
            module,
            sha3_384_init,
            sha3_384_digest,
            SHA3_384_DIGEST_SIZE,
            SHA3_384_BLOCK_SIZE,
            c"sha3-384",
            c"sha3-384-lib",
        )?;
        let mut sha3_512 = build_alg(
            module,
            sha3_512_init,
            sha3_512_digest,
            SHA3_512_DIGEST_SIZE,
            SHA3_512_BLOCK_SIZE,
            c"sha3-512",
            c"sha3-512-lib",
        )?;

        // SAFETY: register and unregister use the same stable heap
        // addresses.  The order mirrors crypto_register_shashes(algs, 4)
        // (crypto/sha3.c:157-159); on partial failure unregister the ones
        // already registered, mirroring the C rollback.
        let ret = unsafe { bindings::crypto_register_shash(&mut *sha3_224) };
        if ret != 0 {
            return Err(Error::from_errno(ret));
        }
        let ret = unsafe { bindings::crypto_register_shash(&mut *sha3_256) };
        if ret != 0 {
            unsafe { bindings::crypto_unregister_shash(&mut *sha3_224) };
            return Err(Error::from_errno(ret));
        }
        let ret = unsafe { bindings::crypto_register_shash(&mut *sha3_384) };
        if ret != 0 {
            unsafe {
                bindings::crypto_unregister_shash(&mut *sha3_224);
                bindings::crypto_unregister_shash(&mut *sha3_256);
            }
            return Err(Error::from_errno(ret));
        }
        let ret = unsafe { bindings::crypto_register_shash(&mut *sha3_512) };
        if ret != 0 {
            unsafe {
                bindings::crypto_unregister_shash(&mut *sha3_224);
                bindings::crypto_unregister_shash(&mut *sha3_256);
                bindings::crypto_unregister_shash(&mut *sha3_384);
            }
            return Err(Error::from_errno(ret));
        }

        Ok(Self {
            sha3_224,
            sha3_256,
            sha3_384,
            sha3_512,
        })
    }
}

impl Drop for Sha3Shash {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe {
            bindings::crypto_unregister_shash(&mut *self.sha3_224);
            bindings::crypto_unregister_shash(&mut *self.sha3_256);
            bindings::crypto_unregister_shash(&mut *self.sha3_384);
            bindings::crypto_unregister_shash(&mut *self.sha3_512);
        }
    }
}
