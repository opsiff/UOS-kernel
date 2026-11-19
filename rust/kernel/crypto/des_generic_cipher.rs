// SPDX-License-Identifier: GPL-2.0

//! DES and Triple DES EDE cipher module crate for RFC-006. Registers the
//! "des" and "des3_ede" ciphers (drivers "des-generic" and
//! "des3_ede-generic", priority 100 each), mirroring crypto/des_generic.c
//! (des_setkey at :19-34, crypto_des_encrypt/decrypt at :36-49,
//! des3_ede_setkey at :51-66, crypto_des3_ede_encrypt/decrypt at :68-81,
//! des_algs at :83-115, crypto_register_algs at :117-119,
//! MODULE_ALIAS_CRYPTO at :130-133), the RUST=n fallback. The tables and
//! key expansion stay in lib/crypto/des.c; this module binds des_expand_key,
//! des_encrypt, des_decrypt, des3_ede_expand_key, des3_ede_encrypt and
//! des3_ede_decrypt (lib/crypto/des.c:705/799/820/841/870/899), the six
//! GPL exports which stay frozen.

use kernel::{bindings, prelude::*};

module! {
    type: DesGeneric,
    name: "des_generic_cipher",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for the DES cipher (Rust)",
    license: "GPL",
    alias: [
        "des",
        "crypto-des",
        "des-generic",
        "crypto-des-generic",
        "des3_ede",
        "crypto-des3_ede",
        "des3_ede-generic",
        "crypto-des3_ede-generic",
    ],
}

unsafe extern "C" fn des_setkey(
    tfm: *mut bindings::crypto_tfm,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // des_setkey (crypto/des_generic.c:19-34): des_expand_key() rejects a
    // non-DES_KEY_SIZE key with -EINVAL and a weak key with -ENOKEY
    // (lib/crypto/des.c:700-707); -ENOKEY maps to -EINVAL only when the TFM
    // forbids weak keys, and any remaining error zeroes the ctx.
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::des_ctx>();
    // SAFETY: in_key holds key_len readable bytes (the core gates key_len by
    // cia_min/max_keysize, crypto/cipher.c:48); des_expand_key writes only
    // through ctx.
    let mut err = unsafe { bindings::des_expand_key(ctx, in_key, key_len) };
    if err == kernel::error::code::ENOKEY.to_errno() {
        // SAFETY: tfm is a valid crypto_tfm; get_flags only reads it.
        err = if unsafe { bindings::crypto_tfm_get_flags(tfm) }
            & bindings::CRYPTO_TFM_REQ_FORBID_WEAK_KEYS
            != 0
        {
            kernel::error::code::EINVAL.to_errno()
        } else {
            0
        };
    }
    if err != 0 {
        // SAFETY: ctx points to the des_ctx sized by cra_ctxsize; zeroing it
        // matches the C memset(dctx, 0, sizeof(*dctx)).
        unsafe {
            core::ptr::write_bytes(
                ctx.cast::<u8>(),
                0,
                core::mem::size_of::<bindings::des_ctx>(),
            )
        };
    }
    err
}

unsafe extern "C" fn crypto_des_encrypt(
    tfm: *mut bindings::crypto_tfm,
    dst: *mut u8,
    src: *const u8,
) {
    // crypto_des_encrypt (crypto/des_generic.c:36-40).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::des_ctx>();
    // SAFETY: expkey is filled by setkey before any encrypt; src holds
    // DES_BLOCK_SIZE readable bytes and dst holds DES_BLOCK_SIZE writable
    // bytes per the C ABI.
    unsafe { bindings::des_encrypt(ctx, dst, src) };
}

unsafe extern "C" fn crypto_des_decrypt(
    tfm: *mut bindings::crypto_tfm,
    dst: *mut u8,
    src: *const u8,
) {
    // crypto_des_decrypt (crypto/des_generic.c:42-46).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::des_ctx>();
    // SAFETY: expkey is filled by setkey before any decrypt; src holds
    // DES_BLOCK_SIZE readable bytes and dst holds DES_BLOCK_SIZE writable
    // bytes per the C ABI.
    unsafe { bindings::des_decrypt(ctx, dst, src) };
}

unsafe extern "C" fn des3_ede_setkey(
    tfm: *mut bindings::crypto_tfm,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // des3_ede_setkey (crypto/des_generic.c:51-66): des3_ede_expand_key()
    // rejects a non-DES3_EDE_KEY_SIZE key with -EINVAL and a k1==k2 or
    // k2==k3 key with -ENOKEY (or -EINVAL in FIPS mode, inside
    // des3_ede_verify_key, include/crypto/internal/des.h:55-75, called from
    // lib/crypto/des.c:831); -ENOKEY maps to -EINVAL only when the TFM
    // forbids weak keys, and any remaining error zeroes the ctx.
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::des3_ede_ctx>();
    // SAFETY: in_key holds key_len readable bytes (the core gates key_len by
    // cia_min/max_keysize, crypto/cipher.c:48); des3_ede_expand_key writes
    // only through ctx.
    let mut err = unsafe { bindings::des3_ede_expand_key(ctx, in_key, key_len) };
    if err == kernel::error::code::ENOKEY.to_errno() {
        // SAFETY: tfm is a valid crypto_tfm; get_flags only reads it.
        err = if unsafe { bindings::crypto_tfm_get_flags(tfm) }
            & bindings::CRYPTO_TFM_REQ_FORBID_WEAK_KEYS
            != 0
        {
            kernel::error::code::EINVAL.to_errno()
        } else {
            0
        };
    }
    if err != 0 {
        // SAFETY: ctx points to the des3_ede_ctx sized by cra_ctxsize;
        // zeroing it matches the C memset(dctx, 0, sizeof(*dctx)).
        unsafe {
            core::ptr::write_bytes(
                ctx.cast::<u8>(),
                0,
                core::mem::size_of::<bindings::des3_ede_ctx>(),
            )
        };
    }
    err
}

unsafe extern "C" fn crypto_des3_ede_encrypt(
    tfm: *mut bindings::crypto_tfm,
    dst: *mut u8,
    src: *const u8,
) {
    // crypto_des3_ede_encrypt (crypto/des_generic.c:68-73).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::des3_ede_ctx>();
    // SAFETY: expkey is filled by setkey before any encrypt; src holds
    // DES3_EDE_BLOCK_SIZE readable bytes and dst holds DES3_EDE_BLOCK_SIZE
    // writable bytes per the C ABI.
    unsafe { bindings::des3_ede_encrypt(ctx, dst, src) };
}

unsafe extern "C" fn crypto_des3_ede_decrypt(
    tfm: *mut bindings::crypto_tfm,
    dst: *mut u8,
    src: *const u8,
) {
    // crypto_des3_ede_decrypt (crypto/des_generic.c:75-79).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::des3_ede_ctx>();
    // SAFETY: expkey is filled by setkey before any decrypt; src holds
    // DES3_EDE_BLOCK_SIZE readable bytes and dst holds DES3_EDE_BLOCK_SIZE
    // writable bytes per the C ABI.
    unsafe { bindings::des3_ede_decrypt(ctx, dst, src) };
}

struct DesGeneric(KBox<[bindings::crypto_alg; 2]>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for DesGeneric {}
// SAFETY: after registration only the crypto core mutates the algs; drop is
// the sole unregister path.
unsafe impl Sync for DesGeneric {}

impl kernel::Module for DesGeneric {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields two valid crypto_algs; every field we use is
        // set below, matching the C initializer for the rest.
        let z = unsafe { core::mem::zeroed::<[bindings::crypto_alg; 2]>() };
        let mut algs = KBox::new(z, GFP_KERNEL)?;
        unsafe {
            // des_algs[0] fields (crypto/des_generic.c:83-96); the rest keeps
            // the zero value, matching the C initializer.
            let des = &mut algs[0];
            (*des).cra_flags = bindings::CRYPTO_ALG_TYPE_CIPHER;
            (*des).cra_blocksize = bindings::DES_BLOCK_SIZE;
            (*des).cra_ctxsize = core::mem::size_of::<bindings::des_ctx>() as c_uint;
            (*des).cra_priority = 100;
            // module.as_ptr() is NULL when builtin; the crypto core tolerates
            // NULL (crypto_check_module_sig, crypto/algapi.c:25-30), and a
            // builtin module cannot unload.
            (*des).cra_module = module.as_ptr();
            (*des).cra_u.cipher.cia_min_keysize = bindings::DES_KEY_SIZE;
            (*des).cra_u.cipher.cia_max_keysize = bindings::DES_KEY_SIZE;
            (*des).cra_u.cipher.cia_setkey = Some(des_setkey);
            (*des).cra_u.cipher.cia_encrypt = Some(crypto_des_encrypt);
            (*des).cra_u.cipher.cia_decrypt = Some(crypto_des_decrypt);
            bindings::shash_set_name(des, c"des".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(des, c"des-generic".as_ptr().cast());

            // des_algs[1] fields (crypto/des_generic.c:97-115); the rest keeps
            // the zero value, matching the C initializer.
            let des3 = &mut algs[1];
            (*des3).cra_flags = bindings::CRYPTO_ALG_TYPE_CIPHER;
            (*des3).cra_blocksize = bindings::DES3_EDE_BLOCK_SIZE;
            (*des3).cra_ctxsize = core::mem::size_of::<bindings::des3_ede_ctx>() as c_uint;
            (*des3).cra_priority = 100;
            (*des3).cra_module = module.as_ptr();
            (*des3).cra_u.cipher.cia_min_keysize = bindings::DES3_EDE_KEY_SIZE;
            (*des3).cra_u.cipher.cia_max_keysize = bindings::DES3_EDE_KEY_SIZE;
            (*des3).cra_u.cipher.cia_setkey = Some(des3_ede_setkey);
            (*des3).cra_u.cipher.cia_encrypt = Some(crypto_des3_ede_encrypt);
            (*des3).cra_u.cipher.cia_decrypt = Some(crypto_des3_ede_decrypt);
            bindings::shash_set_name(des3, c"des3_ede".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(des3, c"des3_ede-generic".as_ptr().cast());
        }
        // SAFETY: the boxed array has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        // crypto_register_algs rolls back the first alg when the second fails
        // (crypto/algapi.c), so a failed init leaves nothing registered.
        match unsafe { bindings::crypto_register_algs(&mut algs[0], 2) } {
            0 => Ok(Self(algs)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for DesGeneric {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_algs(&mut self.0[0], 2) };
    }
}
