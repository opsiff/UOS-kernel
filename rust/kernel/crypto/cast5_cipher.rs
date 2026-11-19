// SPDX-License-Identifier: GPL-2.0

//! CAST5 (CAST-128) generic cipher module crate for RFC-006. Registers the
//! "cast5" cipher (driver "cast5-generic"), mirroring crypto/cast5_generic.c
//! (cast5_setkey at :491-517, cast5_encrypt/decrypt at :363-365/:409-411,
//! cast5_alg at :521-538, MODULE_ALIAS_CRYPTO at :558-559), the RUST=n
//! fallback. The S-boxes and key schedule stay in crypto/cast5_generic.c;
//! this module binds cast5_setkey and __cast5_encrypt and __cast5_decrypt
//! (crypto/cast5_generic.c:491/:303/:370), which the AVX glue
//! (arch/x86/crypto/cast5_avx_glue.c) also consumes, so the C core stays
//! built in both states. The shared tables cast_s1 to s4 stay in
//! crypto/cast_common.c (frozen GPL exports, ported once by the cast6 line).

use kernel::{bindings, prelude::*};

module! {
    type: Cast5Cipher,
    name: "cast5_cipher",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for the CAST5 (CAST-128) cipher (Rust)",
    license: "GPL",
    alias: ["cast5", "crypto-cast5", "cast5-generic", "crypto-cast5-generic"],
}

unsafe extern "C" fn cast5_setkey(
    tfm: *mut bindings::crypto_tfm,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // cast5_setkey (crypto/cast5_generic.c:491-516): accepts any key_len the
    // core gated to CIA_MIN/MAX (5..16) and fills the tfm ctx.
    // SAFETY: in_key holds key_len readable bytes (the core gates key_len by
    // cia_min/max_keysize, crypto/cipher.c:48); cast5_setkey writes only
    // through the tfm ctx, which the core sized by cra_ctxsize.
    unsafe { bindings::cast5_setkey(tfm, in_key, key_len) }
}

unsafe extern "C" fn cast5_encrypt(tfm: *mut bindings::crypto_tfm, dst: *mut u8, src: *const u8) {
    // cast5_encrypt (crypto/cast5_generic.c:363-365).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::cast5_ctx>();
    // SAFETY: ctx is filled by setkey before any encrypt; src holds
    // CAST5_BLOCK_SIZE readable bytes and dst holds CAST5_BLOCK_SIZE writable
    // bytes per the C ABI.
    unsafe { bindings::__cast5_encrypt(ctx, dst, src) };
}

unsafe extern "C" fn cast5_decrypt(tfm: *mut bindings::crypto_tfm, dst: *mut u8, src: *const u8) {
    // cast5_decrypt (crypto/cast5_generic.c:409-411).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::cast5_ctx>();
    // SAFETY: ctx is filled by setkey before any decrypt; src holds
    // CAST5_BLOCK_SIZE readable bytes and dst holds CAST5_BLOCK_SIZE writable
    // bytes per the C ABI.
    unsafe { bindings::__cast5_decrypt(ctx, dst, src) };
}

struct Cast5Cipher(KBox<bindings::crypto_alg>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for Cast5Cipher {}
// SAFETY: after registration only the crypto core mutates the alg; drop is the
// sole unregister path.
unsafe impl Sync for Cast5Cipher {}

impl kernel::Module for Cast5Cipher {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid crypto_alg; every field we use is set below.
        let z = unsafe { core::mem::zeroed::<bindings::crypto_alg>() };
        let mut alg = KBox::new(z, GFP_KERNEL)?;
        unsafe {
            // cast5_alg fields (crypto/cast5_generic.c:521-538); the rest keeps
            // the zero value, matching the C initializer.
            (*alg).cra_flags = bindings::CRYPTO_ALG_TYPE_CIPHER;
            (*alg).cra_blocksize = bindings::CAST5_BLOCK_SIZE;
            (*alg).cra_ctxsize = core::mem::size_of::<bindings::cast5_ctx>() as c_uint;
            (*alg).cra_priority = 100;
            // module.as_ptr() is NULL when builtin; the crypto core tolerates
            // NULL (crypto_check_module_sig, crypto/algapi.c:25-30), and a
            // builtin module cannot unload.
            (*alg).cra_module = module.as_ptr();
            (*alg).cra_u.cipher.cia_min_keysize = bindings::CAST5_MIN_KEY_SIZE;
            (*alg).cra_u.cipher.cia_max_keysize = bindings::CAST5_MAX_KEY_SIZE;
            (*alg).cra_u.cipher.cia_setkey = Some(cast5_setkey);
            (*alg).cra_u.cipher.cia_encrypt = Some(cast5_encrypt);
            (*alg).cra_u.cipher.cia_decrypt = Some(cast5_decrypt);
            bindings::shash_set_name(&mut *alg, c"cast5".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(&mut *alg, c"cast5-generic".as_ptr().cast());
        }
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        match unsafe { bindings::crypto_register_alg(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for Cast5Cipher {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_alg(&mut *self.0) };
    }
}
