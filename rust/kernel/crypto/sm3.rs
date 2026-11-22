// SPDX-License-Identifier: GPL-2.0

//! SM3 shash module crate for RFC-004.  Registers the "sm3" shash (driver
//! "sm3-lib"), mirroring crypto/sm3.c (crypto_sm3_* at :19-52, sm3_alg at
//! :57-71, MODULE_ALIAS_CRYPTO at :88-89), the RUST=n fallback.

use kernel::algo::sm3;
use kernel::{bindings, prelude::*};

const SM3_DIGEST_SIZE: usize = 32;
const SM3_BLOCK_SIZE: usize = 64;

module! {
    type: Sm3Shash,
    name: "sm3_shash",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for SM3 (Rust)",
    license: "GPL",
    alias: [
        "sm3",
        "crypto-sm3",
        "sm3-lib",
        "crypto-sm3-lib",
    ],
}

// crypto_sm3_init (crypto/sm3.c:19-23).
unsafe extern "C" fn crypto_sm3_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sm3_ctx>();
    // SAFETY: the ctx memory is valid for a full sm3_ctx.
    sm3::sm3_init(unsafe { &mut *ctx });
    0
}

// crypto_sm3_update (crypto/sm3.c:25-30).
unsafe extern "C" fn crypto_sm3_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sm3_ctx>();
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: len is non-zero, so the caller handed in a buffer of at
        // least len bytes at data; a zero len skips the read like the C.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    // SAFETY: the ctx memory is valid for a full sm3_ctx.
    sm3::sm3_update(unsafe { &mut *ctx }, data);
    0
}

// crypto_sm3_final (crypto/sm3.c:32-36).
unsafe extern "C" fn crypto_sm3_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sm3_ctx>();
    // SAFETY: out holds SM3_DIGEST_SIZE writable bytes per the C ABI, the
    // size the crypto core derived from digestsize.
    let out = unsafe { core::slice::from_raw_parts_mut(out, SM3_DIGEST_SIZE) };
    // SAFETY: the ctx memory is valid for a full sm3_ctx.
    sm3::sm3_final(unsafe { &mut *ctx }, out);
    0
}

// crypto_sm3_digest (crypto/sm3.c:38-43): the one-shot sm3().
unsafe extern "C" fn crypto_sm3_digest(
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
    // SAFETY: out holds SM3_DIGEST_SIZE writable bytes per the C ABI.
    let out = unsafe { core::slice::from_raw_parts_mut(out, SM3_DIGEST_SIZE) };
    sm3::sm3(data, out);
    0
}

// crypto_sm3_export_core (crypto/sm3.c:45-49): memcpy of the whole ctx.
unsafe extern "C" fn crypto_sm3_export_core(
    desc: *mut bindings::shash_desc,
    out: *mut core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sm3_ctx>();
    // SAFETY: out holds sizeof(struct sm3_ctx) writable bytes per the C
    // ABI; the copy reads exactly that many bytes from ctx.
    unsafe {
        core::ptr::copy_nonoverlapping(
            ctx.cast::<u8>(),
            out.cast::<u8>(),
            core::mem::size_of::<bindings::sm3_ctx>(),
        );
    }
    0
}

// crypto_sm3_import_core (crypto/sm3.c:51-55).
unsafe extern "C" fn crypto_sm3_import_core(
    desc: *mut bindings::shash_desc,
    in_: *const core::ffi::c_void,
) -> c_int {
    // SAFETY: desc owns the desc ctx; the crypto core sized it by descsize.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::sm3_ctx>();
    // SAFETY: in_ holds sizeof(struct sm3_ctx) readable bytes and ctx the
    // desc ctx writable bytes per the C ABI.
    unsafe {
        core::ptr::copy_nonoverlapping(
            in_.cast::<u8>(),
            ctx.cast::<u8>(),
            core::mem::size_of::<bindings::sm3_ctx>(),
        );
    }
    0
}

// Fields mirror crypto/sm3.c sm3_alg (:57-71): the one and only entry.
fn build_alg(module: &ThisModule) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.init = Some(crypto_sm3_init);
    alg.update = Some(crypto_sm3_update);
    alg.final_ = Some(crypto_sm3_final);
    alg.digest = Some(crypto_sm3_digest);
    alg.export_core = Some(crypto_sm3_export_core);
    alg.import_core = Some(crypto_sm3_import_core);
    alg.descsize = core::mem::size_of::<bindings::sm3_ctx>() as c_uint;
    // SAFETY: shash_alg_halg returns the common hash part of alg.
    let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
    unsafe {
        (*halg).digestsize = SM3_DIGEST_SIZE as c_uint;
        // statesize stays zeroed, like the C (no export/import, only the
        // export_core/import_core variants).
        (*halg).base.cra_priority = 300;
        (*halg).base.cra_blocksize = SM3_BLOCK_SIZE as c_uint;
        // module.as_ptr() is NULL when builtin; the crypto core tolerates
        // NULL, and a builtin module cannot unload.
        (*halg).base.cra_module = module.as_ptr();
        bindings::shash_set_name(&mut (*halg).base, c"sm3".to_bytes_with_nul().as_ptr());
        bindings::shash_set_driver_name(&mut (*halg).base, c"sm3-lib".as_ptr().cast());
    }
    Ok(alg)
}

struct Sm3Shash {
    sm3: KBox<bindings::shash_alg>,
}

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for Sm3Shash {}
// SAFETY: after registration only the crypto core mutates the alg; drop is
// the sole unregister path.
unsafe impl Sync for Sm3Shash {}

impl kernel::Module for Sm3Shash {
    fn init(module: &'static ThisModule) -> Result<Self> {
        let mut sm3 = build_alg(module)?;

        // SAFETY: register and unregister use the same stable heap address.
        let ret = unsafe { bindings::crypto_register_shash(&mut *sm3) };
        if ret != 0 {
            return Err(Error::from_errno(ret));
        }

        Ok(Self { sm3 })
    }
}

impl Drop for Sm3Shash {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe {
            bindings::crypto_unregister_shash(&mut *self.sm3);
        }
    }
}
