// SPDX-License-Identifier: GPL-2.0

//! CRC32 shash module crate for RFC-004. Registers the "crc32" shash
//! (driver "crc32-lib"), mirroring crypto/crc32.c (crc32_* at :22-111,
//! MODULE_ALIAS_CRYPTO at :129), the RUST=n fallback.
use kernel::{bindings, prelude::*};

module! {
    type: Crc32Shash,
    name: "crc32_shash",
    authors: ["Rust for Linux Contributors"],
    description: "CRC32 calculations wrapper for lib/crc32 (Rust)",
    license: "GPL",
    alias: ["crc32", "crypto-crc32"],
}

unsafe extern "C" fn crc32_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc is owned by this operation; ctx pointers are valid.
    let tfm_ctx = unsafe { bindings::crypto_shash_ctx((*desc).tfm) }.cast::<u32>();
    unsafe { *bindings::shash_desc_ctx(desc).cast::<u32>() = *tfm_ctx };
    0
}

unsafe extern "C" fn crc32_setkey(
    tfm: *mut bindings::crypto_shash,
    key: *const u8,
    keylen: c_uint,
) -> c_int {
    if keylen != size_of::<u32>() as c_uint {
        return EINVAL.to_errno();
    }
    // SAFETY: key holds CHKSUM_DIGEST_SIZE readable bytes.
    let le = unsafe { u32::from_le_bytes(core::ptr::read_unaligned(key.cast::<[u8; 4]>())) };
    unsafe { *bindings::crypto_shash_ctx(tfm).cast::<u32>() = le };
    0
}

unsafe extern "C" fn crc32_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<u32>();
    // SAFETY: data holds len readable bytes.
    unsafe { *ctx = bindings::crc32_le(*ctx, data.cast(), len as usize) };
    0
}

unsafe extern "C" fn crc32_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc ctx belongs to this operation; out holds CHKSUM_DIGEST_SIZE writable bytes.
    let crc = unsafe { *bindings::shash_desc_ctx(desc).cast::<u32>() };
    // No final XOR 0xFFFFFFFF, like crc32_le (crypto/crc32.c:66).
    let bytes = crc.to_le_bytes();
    unsafe { core::ptr::write_unaligned(out.cast::<[u8; 4]>(), bytes) };
    0
}

unsafe extern "C" fn crc32_cra_init(tfm: *mut bindings::crypto_tfm) -> c_int {
    // SAFETY: tfm has at least CHKSUM_DIGEST_SIZE ctx bytes.
    // No default init with ~0 (crypto/crc32.c:21).
    unsafe { *bindings::crypto_tfm_ctx(tfm).cast::<u32>() = 0 };
    0
}

struct Crc32Shash(KBox<bindings::shash_alg>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for Crc32Shash {}
// SAFETY: after registration only the crypto core mutates the alg; drop is the
// sole unregister path.
unsafe impl Sync for Crc32Shash {}

impl kernel::Module for Crc32Shash {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
        let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
        let mut alg = KBox::new(z, GFP_KERNEL)?;
        alg.init = Some(crc32_init);
        alg.update = Some(crc32_update);
        alg.final_ = Some(crc32_final);
        alg.setkey = Some(crc32_setkey);
        alg.descsize = size_of::<u32>() as c_uint;
        // SAFETY: shash_alg_halg returns the common hash part of alg.
        let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
        unsafe {
            (*halg).digestsize = 4; // CHKSUM_DIGEST_SIZE (crypto/crc32.c:19)
            (*halg).base.cra_priority = 100;
            (*halg).base.cra_flags = bindings::CRYPTO_ALG_OPTIONAL_KEY;
            (*halg).base.cra_blocksize = 1; // CHKSUM_BLOCK_SIZE (crypto/crc32.c:18)
            (*halg).base.cra_ctxsize = size_of::<u32>() as c_uint;
            // module.as_ptr() is NULL when builtin (macros/module.rs:519-522); the
            // crypto core tolerates NULL (crypto/algapi.c:21-26), builtin cannot unload.
            (*halg).base.cra_module = module.as_ptr();
            (*halg).base.cra_init = Some(crc32_cra_init);
            bindings::shash_set_name(&mut (*halg).base, c"crc32".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(&mut (*halg).base, c"crc32-lib".as_ptr().cast());
        }
        // finup/digest stay NULL; the core installs shash_default_finup/digest
        // (crypto/shash.c:450-452); formal impl adds them per RFC-004 section 3.2.
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        match unsafe { bindings::crypto_register_shash(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for Crc32Shash {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_shash(&mut *self.0) };
    }
}
