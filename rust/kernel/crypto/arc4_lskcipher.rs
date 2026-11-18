// SPDX-License-Identifier: GPL-2.0

//! ARC4 lskcipher module crate (RFC-006 section 3). Registers the "arc4"
//! lskcipher (driver "arc4-generic"), mirroring crypto/arc4.c (crypto_arc4_*
//! at :19-47, arc4_alg at :49-64, MODULE_ALIAS_CRYPTO at :82), the RUST=n
//! fallback. The key schedule and the cipher core stay in lib/crypto/arc4.c
//! (arc4_setkey, arc4_crypt); this crate only replaces the lskcipher
//! registration shell.

use kernel::{bindings, prelude::*};

module! {
    type: Arc4Lskcipher,
    name: "arc4_lskcipher",
    authors: ["Rust for Linux Contributors"],
    description: "ARC4 cipher lskcipher wrapper for lib/crypto/arc4 (Rust)",
    license: "GPL",
    alias: ["arc4", "ecb(arc4)", "crypto-ecb(arc4)"],
}

unsafe extern "C" fn arc4_setkey(
    tfm: *mut bindings::crypto_lskcipher,
    key: *const u8,
    keylen: c_uint,
) -> c_int {
    // SAFETY: tfm owns an arc4_ctx context (co.base.cra_ctxsize); setkey may
    // write it (crypto/arc4.c:22-24).
    let ctx = unsafe { bindings::crypto_lskcipher_ctx(tfm) }.cast::<bindings::arc4_ctx>();
    // SAFETY: key holds keylen readable bytes; key lengths outside
    // co.min_keysize..=co.max_keysize never reach the callback, the core
    // rejects them first (crypto/lskcipher.c:59-60).
    unsafe { bindings::arc4_setkey(ctx, key, keylen) }
}

unsafe extern "C" fn arc4_crypt(
    tfm: *mut bindings::crypto_lskcipher,
    src: *const u8,
    dst: *mut u8,
    nbytes: c_uint,
    siv: *mut u8,
    flags: u32,
) -> c_int {
    // SAFETY: tfm owns an arc4_ctx context; encrypt/decrypt only read it.
    let ctx = unsafe { bindings::crypto_lskcipher_ctx(tfm) }.cast::<bindings::arc4_ctx>();
    if (flags & bindings::CRYPTO_LSKCIPHER_FLAG_CONT as u32) == 0 {
        // SAFETY: ctx holds size_of::<arc4_ctx>() readable bytes; siv holds
        // co.statesize writable bytes (crypto/arc4.c:33-35).
        unsafe {
            core::ptr::copy_nonoverlapping(ctx.cast::<u8>(), siv, size_of::<bindings::arc4_ctx>())
        };
    }
    // SAFETY: siv holds co.statesize writable bytes; dst holds nbytes
    // writable bytes; src holds nbytes readable bytes (crypto/arc4.c:37-38).
    unsafe { bindings::arc4_crypt(siv.cast(), dst, src, nbytes) };
    0
}

unsafe extern "C" fn arc4_init(_tfm: *mut bindings::crypto_lskcipher) -> c_int {
    // SAFETY: prints the same ratelimited obsolete-skcipher warning as
    // crypto/arc4.c:43-44, touching no state.
    unsafe { bindings::arc4_obsolete_warn() };
    0
}

struct Arc4Lskcipher(KBox<bindings::lskcipher_alg>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for Arc4Lskcipher {}
// SAFETY: after registration only the crypto core mutates the alg; drop is the
// sole unregister path.
unsafe impl Sync for Arc4Lskcipher {}

impl kernel::Module for Arc4Lskcipher {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid lskcipher_alg; every field we use is
        // set below.
        let z = unsafe { core::mem::zeroed::<bindings::lskcipher_alg>() };
        let mut alg = KBox::new(z, GFP_KERNEL)?;
        alg.setkey = Some(arc4_setkey);
        alg.encrypt = Some(arc4_crypt);
        alg.decrypt = Some(arc4_crypt);
        alg.init = Some(arc4_init);
        // bindgen types decimal macros as i32; the core keeps c_uint fields.
        alg.co.min_keysize = bindings::ARC4_MIN_KEY_SIZE as c_uint;
        alg.co.max_keysize = bindings::ARC4_MAX_KEY_SIZE as c_uint;
        alg.co.statesize = size_of::<bindings::arc4_ctx>() as c_uint;
        unsafe {
            bindings::lskcipher_set_name(&mut *alg, c"arc4".to_bytes_with_nul().as_ptr());
            bindings::lskcipher_set_driver_name(
                &mut *alg,
                c"arc4-generic".to_bytes_with_nul().as_ptr(),
            );
            // crypto/arc4.c:52.
            alg.co.base.cra_priority = 100;
            // crypto/arc4.c:53.
            alg.co.base.cra_blocksize = bindings::ARC4_BLOCK_SIZE as c_uint;
            // crypto/arc4.c:54.
            alg.co.base.cra_ctxsize = size_of::<bindings::arc4_ctx>() as c_uint;
            // ARC4_ALIGN - 1 (crypto/arc4.c:55).
            alg.co.base.cra_alignmask = align_of::<bindings::arc4_ctx>() as c_uint - 1;
            alg.co.base.cra_module = module.as_ptr();
        }
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        match unsafe { bindings::crypto_register_lskcipher(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for Arc4Lskcipher {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_lskcipher(&mut *self.0) };
    }
}
