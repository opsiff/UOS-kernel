// SPDX-License-Identifier: GPL-2.0

//! Blowfish generic cipher module crate for RFC-006. Registers the "blowfish"
//! cipher (driver "blowfish-generic"), mirroring crypto/blowfish_generic.c
//! (bf_encrypt/bf_decrypt at :37-67 and :69-99, alg at :101-115 and
//! crypto_register_alg at :119, MODULE_ALIAS_CRYPTO at :132-133), the
//! RUST=n fallback. The key schedule
//! and the P/S tables stay in
//! crypto/blowfish_common.c; this module binds blowfish_setkey
//! (crypto/blowfish_common.c:345, EXPORT_SYMBOL_GPL at :395) and implements the
//! round loop over struct bf_ctx (include/crypto/blowfish.h:16-19) in Rust.

use kernel::{bindings, prelude::*};

module! {
    type: BlowfishGeneric,
    name: "blowfish_generic_cipher",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for the Blowfish cipher (Rust)",
    license: "GPL",
    alias: [
        "blowfish",
        "crypto-blowfish",
        "blowfish-generic",
        "crypto-blowfish-generic",
    ],
}

fn bf_f(s: &[u32; 1024], x: u32) -> u32 {
    // bf_F macro (crypto/blowfish_generic.c:32-33): ((S[GET32_0(x)] +
    // S[256 + GET32_1(x)]) ^ S[512 + GET32_2(x)]) + S[768 + GET32_3(x)].
    // u32 overflow wraps here exactly as the C unsigned arithmetic does.
    let t = s[((x >> 24) & 0xff) as usize].wrapping_add(s[256 + ((x >> 16) & 0xff) as usize])
        ^ s[512 + ((x >> 8) & 0xff) as usize];
    t.wrapping_add(s[768 + (x & 0xff) as usize])
}

// bf_encrypt round loop (crypto/blowfish_generic.c:45-60): ROUND(yr, yl, n)
// expands to yl ^= P[n]; yr ^= bf_F(yl) for even n and to the mirrored
// assignment for odd n, then yl ^= P[16]; yr ^= P[17].
fn rounds_encrypt(yl: &mut u32, yr: &mut u32, p: &[u32; 18], s: &[u32; 1024]) {
    for n in (0..16).step_by(2) {
        *yl ^= p[n];
        *yr ^= bf_f(s, *yl);
        *yr ^= p[n + 1];
        *yl ^= bf_f(s, *yr);
    }
    *yl ^= p[16];
    *yr ^= p[17];
}

// bf_decrypt round loop (crypto/blowfish_generic.c:77-92): P[17] down to P[2],
// then yl ^= P[1]; yr ^= P[0].
fn rounds_decrypt(yl: &mut u32, yr: &mut u32, p: &[u32; 18], s: &[u32; 1024]) {
    let mut n: usize = 17;
    loop {
        *yl ^= p[n];
        *yr ^= bf_f(s, *yl);
        n -= 1;
        if n < 2 {
            break;
        }
        *yr ^= p[n];
        *yl ^= bf_f(s, *yr);
        n -= 1;
        if n < 2 {
            break;
        }
    }
    *yl ^= p[1];
    *yr ^= p[0];
}

unsafe extern "C" fn blowfish_encrypt(
    tfm: *mut bindings::crypto_tfm,
    dst: *mut u8,
    src: *const u8,
) {
    // bf_encrypt (crypto/blowfish_generic.c:37-67).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::bf_ctx>();
    let (mut yl, mut yr) = unsafe {
        // SAFETY: src holds BF_BLOCK_SIZE readable bytes, the crypto core
        // contract for the cipher callbacks (one full block, possibly
        // unaligned).
        let src = src.cast::<[u8; 4]>();
        (
            u32::from_be_bytes(core::ptr::read_unaligned(src)),
            u32::from_be_bytes(core::ptr::read_unaligned(src.add(1))),
        )
    };
    unsafe {
        // SAFETY: setkey has finished before the core dispatches any encrypt;
        // p and s are only read here.
        let ctx = &*ctx;
        rounds_encrypt(&mut yl, &mut yr, &ctx.p, &ctx.s);
    }
    unsafe {
        // SAFETY: dst holds BF_BLOCK_SIZE writable bytes, the crypto core
        // contract; the C output order is yr first, then yl.
        let dst = dst.cast::<[u8; 4]>();
        core::ptr::write_unaligned(dst, yr.to_be_bytes());
        core::ptr::write_unaligned(dst.add(1), yl.to_be_bytes());
    }
}

unsafe extern "C" fn blowfish_decrypt(
    tfm: *mut bindings::crypto_tfm,
    dst: *mut u8,
    src: *const u8,
) {
    // bf_decrypt (crypto/blowfish_generic.c:69-99).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::bf_ctx>();
    let (mut yl, mut yr) = unsafe {
        // SAFETY: src holds BF_BLOCK_SIZE readable bytes, the crypto core
        // contract for the cipher callbacks.
        let src = src.cast::<[u8; 4]>();
        (
            u32::from_be_bytes(core::ptr::read_unaligned(src)),
            u32::from_be_bytes(core::ptr::read_unaligned(src.add(1))),
        )
    };
    unsafe {
        // SAFETY: setkey has finished before the core dispatches any decrypt;
        // p and s are only read here.
        let ctx = &*ctx;
        rounds_decrypt(&mut yl, &mut yr, &ctx.p, &ctx.s);
    }
    unsafe {
        // SAFETY: dst holds BF_BLOCK_SIZE writable bytes, the crypto core
        // contract; the C output order is yr first, then yl.
        let dst = dst.cast::<[u8; 4]>();
        core::ptr::write_unaligned(dst, yr.to_be_bytes());
        core::ptr::write_unaligned(dst.add(1), yl.to_be_bytes());
    }
}

struct BlowfishGeneric(KBox<bindings::crypto_alg>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for BlowfishGeneric {}
// SAFETY: after registration only the crypto core mutates the alg; drop is the
// sole unregister path.
unsafe impl Sync for BlowfishGeneric {}

impl kernel::Module for BlowfishGeneric {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid crypto_alg; every field we use is set
        // below, matching the C initializer (crypto/blowfish_generic.c:102-119).
        let z = unsafe { core::mem::zeroed::<bindings::crypto_alg>() };
        let mut alg = KBox::new(z, GFP_KERNEL)?;
        unsafe {
            (*alg).cra_flags = bindings::CRYPTO_ALG_TYPE_CIPHER;
            (*alg).cra_blocksize = bindings::BF_BLOCK_SIZE;
            (*alg).cra_ctxsize = core::mem::size_of::<bindings::bf_ctx>() as c_uint;
            (*alg).cra_priority = 100;
            // module.as_ptr() is NULL when builtin; the crypto core tolerates
            // NULL (crypto_check_module_sig, crypto/algapi.c:25-30), and a
            // builtin module cannot unload.
            (*alg).cra_module = module.as_ptr();
            (*alg).cra_u.cipher.cia_min_keysize = bindings::BF_MIN_KEY_SIZE;
            (*alg).cra_u.cipher.cia_max_keysize = bindings::BF_MAX_KEY_SIZE;
            // The C generic sets cia_setkey to the exported blowfish_setkey
            // (crypto/blowfish_generic.c:112); no weak key check exists on
            // either side (crypto/blowfish_common.c:392).
            (*alg).cra_u.cipher.cia_setkey = Some(bindings::blowfish_setkey);
            (*alg).cra_u.cipher.cia_encrypt = Some(blowfish_encrypt);
            (*alg).cra_u.cipher.cia_decrypt = Some(blowfish_decrypt);
            bindings::shash_set_name(&mut *alg, c"blowfish".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(&mut *alg, c"blowfish-generic".as_ptr().cast());
        }
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        match unsafe { bindings::crypto_register_alg(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for BlowfishGeneric {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_alg(&mut *self.0) };
    }
}
