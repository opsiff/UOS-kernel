// SPDX-License-Identifier: GPL-2.0

//! SM4 generic cipher module crate for RFC-006. Registers the "sm4" cipher
//! (driver "sm4-generic"), mirroring crypto/sm4_generic.c (sm4_setkey at
//! :31-37, sm4_encrypt/decrypt at :41-55, sm4_alg at :57-74,
//! MODULE_ALIAS_CRYPTO at :91-92), the RUST=n fallback. The tables and key
//! schedule stay in crypto/sm4.c; this module binds sm4_expandkey and
//! sm4_crypt_block (crypto/sm4.c:119/160).

use kernel::{bindings, prelude::*};

module! {
    type: Sm4Generic,
    name: "sm4_generic_cipher",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for the SM4 cipher (Rust)",
    license: "GPL",
    alias: ["sm4", "crypto-sm4", "sm4-generic", "crypto-sm4-generic"],
}

unsafe extern "C" fn sm4_setkey(
    tfm: *mut bindings::crypto_tfm,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // sm4_setkey (crypto/sm4_generic.c:31-37): sm4_expandkey() rejects a
    // non-SM4_KEY_SIZE key with -EINVAL (crypto/sm4.c:126).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::sm4_ctx>();
    // SAFETY: in_key holds key_len readable bytes (the core gates key_len by
    // cia_min/max_keysize, crypto/cipher.c:48); sm4_expandkey writes only
    // through ctx.
    unsafe { bindings::sm4_expandkey(ctx, in_key, key_len) }
}

unsafe extern "C" fn sm4_encrypt(tfm: *mut bindings::crypto_tfm, dst: *mut u8, src: *const u8) {
    // sm4_encrypt (crypto/sm4_generic.c:41-46).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::sm4_ctx>();
    // SAFETY: rkey_enc is filled by setkey before any encrypt; src holds
    // SM4_BLOCK_SIZE readable bytes and dst holds SM4_BLOCK_SIZE writable
    // bytes per the C ABI.
    unsafe { bindings::sm4_crypt_block((*ctx).rkey_enc.as_ptr(), dst, src) };
}

unsafe extern "C" fn sm4_decrypt(tfm: *mut bindings::crypto_tfm, dst: *mut u8, src: *const u8) {
    // sm4_decrypt (crypto/sm4_generic.c:50-55).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::sm4_ctx>();
    // SAFETY: rkey_dec is filled by setkey before any decrypt; src holds
    // SM4_BLOCK_SIZE readable bytes and dst holds SM4_BLOCK_SIZE writable
    // bytes per the C ABI.
    unsafe { bindings::sm4_crypt_block((*ctx).rkey_dec.as_ptr(), dst, src) };
}

struct Sm4Generic(KBox<bindings::crypto_alg>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for Sm4Generic {}
// SAFETY: after registration only the crypto core mutates the alg; drop is the
// sole unregister path.
unsafe impl Sync for Sm4Generic {}

impl kernel::Module for Sm4Generic {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid crypto_alg; every field we use is set below.
        let z = unsafe { core::mem::zeroed::<bindings::crypto_alg>() };
        let mut alg = KBox::new(z, GFP_KERNEL)?;
        unsafe {
            // sm4_alg fields (crypto/sm4_generic.c:57-74); the rest keeps the
            // zero value, matching the C initializer.
            (*alg).cra_flags = bindings::CRYPTO_ALG_TYPE_CIPHER;
            (*alg).cra_blocksize = bindings::SM4_BLOCK_SIZE;
            (*alg).cra_ctxsize = core::mem::size_of::<bindings::sm4_ctx>() as c_uint;
            (*alg).cra_priority = 100;
            // module.as_ptr() is NULL when builtin; the crypto core tolerates
            // NULL (crypto_check_module_sig, crypto/algapi.c:25-30), and a
            // builtin module cannot unload.
            (*alg).cra_module = module.as_ptr();
            (*alg).cra_u.cipher.cia_min_keysize = bindings::SM4_KEY_SIZE;
            (*alg).cra_u.cipher.cia_max_keysize = bindings::SM4_KEY_SIZE;
            (*alg).cra_u.cipher.cia_setkey = Some(sm4_setkey);
            (*alg).cra_u.cipher.cia_encrypt = Some(sm4_encrypt);
            (*alg).cra_u.cipher.cia_decrypt = Some(sm4_decrypt);
            bindings::shash_set_name(&mut *alg, c"sm4".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(&mut *alg, c"sm4-generic".as_ptr().cast());
        }
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        match unsafe { bindings::crypto_register_alg(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for Sm4Generic {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_alg(&mut *self.0) };
    }
}
