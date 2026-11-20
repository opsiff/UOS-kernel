// SPDX-License-Identifier: GPL-2.0

//! Twofish generic cipher module crate for RFC-006. Registers the
//! "twofish" cipher (driver "twofish-generic", priority 100), mirroring
//! crypto/twofish_generic.c (G1/G2 at :40-48, ENCROUND/DECROUND at
//! :53-66, INPACK/OUTUNPACK at :85-90, twofish_encrypt/decrypt at
//! :95-163, alg at :164-178, MODULE_ALIAS_CRYPTO at :195-196), the
//! RUST=n fallback. The key schedule and the S-box/MDS/RS tables stay
//! in crypto/twofish_common.c; this module binds twofish_setkey
//! (crypto/twofish_common.c:686, EXPORT_SYMBOL_GPL at :690) and
//! implements the round loop over struct twofish_ctx
//! (include/crypto/twofish.h:17-19) in Rust. The C generic object is
//! simply not built when CONFIG_CRYPTO_TWOFISH_RUST is set
//! (crypto/Makefile:125), and twofish_common.o stays built in every
//! state because the x86 asm glue consumes __twofish_setkey and
//! twofish_setkey (arch/x86/crypto/twofish_glue.c:77,
//! twofish_glue_3way.c:26, twofish_avx_glue.c:32).

use kernel::{bindings, prelude::*};

module! {
    type: TwofishCipher,
    name: "twofish_cipher",
    authors: ["Rust for Linux Contributors"],
    description: "Twofish Cipher Algorithm (Rust)",
    license: "GPL",
    alias: [
        "twofish",
        "crypto-twofish",
        "twofish-generic",
        "crypto-twofish-generic",
    ],
}

// G1 (crypto/twofish_generic.c:40-42): the straight g() function, four
// key-dependent S-box lookups XORed together.
fn g1(s: &[[u32; 256]; 4], a: u32) -> u32 {
    s[0][(a & 0xff) as usize]
        ^ s[1][((a >> 8) & 0xff) as usize]
        ^ s[2][((a >> 16) & 0xff) as usize]
        ^ s[3][(a >> 24) as usize]
}

// G2 (crypto/twofish_generic.c:44-48): g() with the high 32-bit word
// rotated by 8 bits, i.e. the S-box row order shifted by one.
fn g2(s: &[[u32; 256]; 4], b: u32) -> u32 {
    s[1][(b & 0xff) as usize]
        ^ s[2][((b >> 8) & 0xff) as usize]
        ^ s[3][((b >> 16) & 0xff) as usize]
        ^ s[0][(b >> 24) as usize]
}

// ENCROUND (crypto/twofish_generic.c:53-59): the PHT, the subkey XORs
// and the 1-bit rotations of one encryption Feistel round. a and b are
// read-only inputs, c and d are updated in place, exactly like the C
// macro's lvalue parameters.
fn enc_round(ctx: &bindings::twofish_ctx, n: usize, a: u32, b: u32, c: &mut u32, d: &mut u32) {
    // x = G1(a); y = G2(b); x += y; y += x + k[2*n+1].
    let x = g1(&ctx.s, a).wrapping_add(g2(&ctx.s, b));
    let y = g2(&ctx.s, b).wrapping_add(x.wrapping_add(ctx.k[2 * n + 1]));
    // c ^= x + k[2*n]; c = ror32(c, 1); d = rol32(d, 1) ^ y.
    *c ^= x.wrapping_add(ctx.k[2 * n]);
    *c = (*c).rotate_right(1);
    *d = (*d).rotate_left(1) ^ y;
}

// DECROUND (crypto/twofish_generic.c:60-66): the inverse encryption
// round; note the subkey/rotation order differs from ENCROUND.
fn dec_round(ctx: &bindings::twofish_ctx, n: usize, a: u32, b: u32, c: &mut u32, d: &mut u32) {
    // x = G1(a); y = G2(b); x += y; y += x.
    let x = g1(&ctx.s, a).wrapping_add(g2(&ctx.s, b));
    let y = g2(&ctx.s, b).wrapping_add(x);
    // d ^= y + k[2*n+1]; d = ror32(d, 1); c = rol32(c, 1); c ^= x + k[2*n].
    *d ^= y.wrapping_add(ctx.k[2 * n + 1]);
    *d = (*d).rotate_right(1);
    *c = (*c).rotate_left(1);
    *c ^= x.wrapping_add(ctx.k[2 * n]);
}

// get_unaligned_le32 (linux/unaligned.h) equivalent: load one
// little-endian 32-bit word without alignment requirements.
fn read_block_word(src: *const u8, i: usize) -> u32 {
    // SAFETY: the crypto core hands the cipher callbacks one full block
    // (16 bytes, possibly unaligned); word i covers in[4*i .. 4*i+4].
    unsafe {
        let p = src.add(4 * i).cast::<[u8; 4]>();
        u32::from_le_bytes(core::ptr::read_unaligned(p))
    }
}

// put_unaligned_le32 (linux/unaligned.h) equivalent: store one
// little-endian 32-bit word without alignment requirements.
fn write_block_word(dst: *mut u8, i: usize, v: u32) {
    // SAFETY: dst points to one writable block, the crypto core
    // contract for the cipher callbacks.
    unsafe {
        let p = dst.add(4 * i).cast::<[u8; 4]>();
        core::ptr::write_unaligned(p, v.to_le_bytes());
    }
}

unsafe extern "C" fn twofish_encrypt(tfm: *mut bindings::crypto_tfm, out: *mut u8, in_: *const u8) {
    // twofish_encrypt (crypto/twofish_generic.c:95-128).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by
    // cra_ctxsize and dispatches only after setkey ran.
    let ctx = unsafe { &*bindings::crypto_tfm_ctx(tfm).cast::<bindings::twofish_ctx>() };
    // Input whitening and packing, INPACK (crypto/twofish_generic.c:106-109).
    let mut a = read_block_word(in_, 0) ^ ctx.w[0];
    let mut b = read_block_word(in_, 1) ^ ctx.w[1];
    let mut c = read_block_word(in_, 2) ^ ctx.w[2];
    let mut d = read_block_word(in_, 3) ^ ctx.w[3];
    // Encryption Feistel cycles, ENCCYCLE 0..7
    // (crypto/twofish_generic.c:112-119): each cycle is ENCROUND on
    // (a, b, c, d) then ENCROUND on the re-ordered (c, d, a, b).
    for n in 0..8 {
        enc_round(ctx, 2 * n, a, b, &mut c, &mut d);
        enc_round(ctx, 2 * n + 1, c, d, &mut a, &mut b);
    }
    // Output whitening and unpacking, OUTUNPACK
    // (crypto/twofish_generic.c:122-125): c, d, a, b in that order.
    c ^= ctx.w[4];
    write_block_word(out, 0, c);
    d ^= ctx.w[5];
    write_block_word(out, 1, d);
    a ^= ctx.w[6];
    write_block_word(out, 2, a);
    b ^= ctx.w[7];
    write_block_word(out, 3, b);
}

unsafe extern "C" fn twofish_decrypt(tfm: *mut bindings::crypto_tfm, out: *mut u8, in_: *const u8) {
    // twofish_decrypt (crypto/twofish_generic.c:130-163).
    // SAFETY: tfm owns the tfm ctx; the crypto core sized it by
    // cra_ctxsize and dispatches only after setkey ran.
    let ctx = unsafe { &*bindings::crypto_tfm_ctx(tfm).cast::<bindings::twofish_ctx>() };
    // Input whitening and packing (crypto/twofish_generic.c:134-137):
    // the decrypt order is c, d, a, b with the high whitening subkeys.
    let mut c = read_block_word(in_, 0) ^ ctx.w[4];
    let mut d = read_block_word(in_, 1) ^ ctx.w[5];
    let mut a = read_block_word(in_, 2) ^ ctx.w[6];
    let mut b = read_block_word(in_, 3) ^ ctx.w[7];
    // Decryption Feistel cycles, DECCYCLE 7..0
    // (crypto/twofish_generic.c:141-148): DECROUND(2n+1) on
    // (c, d, a, b) then DECROUND(2n) on (a, b, c, d).
    for n in (0..8).rev() {
        dec_round(ctx, 2 * n + 1, c, d, &mut a, &mut b);
        dec_round(ctx, 2 * n, a, b, &mut c, &mut d);
    }
    // Output whitening and unpacking (crypto/twofish_generic.c:151-154):
    // a, b, c, d in that order with the low whitening subkeys.
    a ^= ctx.w[0];
    write_block_word(out, 0, a);
    b ^= ctx.w[1];
    write_block_word(out, 1, b);
    c ^= ctx.w[2];
    write_block_word(out, 2, c);
    d ^= ctx.w[3];
    write_block_word(out, 3, d);
}

struct TwofishCipher(KBox<bindings::crypto_alg>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for TwofishCipher {}
// SAFETY: after registration only the crypto core mutates the alg; drop is the
// sole unregister path.
unsafe impl Sync for TwofishCipher {}

impl kernel::Module for TwofishCipher {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid crypto_alg; every field we use is set
        // below, matching the C initializer (crypto/twofish_generic.c:164-178).
        let z = unsafe { core::mem::zeroed::<bindings::crypto_alg>() };
        let mut alg = KBox::new(z, GFP_KERNEL)?;
        unsafe {
            (*alg).cra_flags = bindings::CRYPTO_ALG_TYPE_CIPHER;
            (*alg).cra_blocksize = bindings::TF_BLOCK_SIZE;
            (*alg).cra_ctxsize = core::mem::size_of::<bindings::twofish_ctx>() as c_uint;
            (*alg).cra_priority = 100;
            // module.as_ptr() is NULL when builtin; the crypto core tolerates
            // NULL (crypto_check_module_sig, crypto/algapi.c:25-30), and a
            // builtin module cannot unload.
            (*alg).cra_module = module.as_ptr();
            (*alg).cra_u.cipher.cia_min_keysize = bindings::TF_MIN_KEY_SIZE;
            (*alg).cra_u.cipher.cia_max_keysize = bindings::TF_MAX_KEY_SIZE;
            // The C generic sets cia_setkey to the exported twofish_setkey
            // (crypto/twofish_generic.c:175); the Rust side binds the same C
            // symbol, so the key schedule stays identical in both states.
            (*alg).cra_u.cipher.cia_setkey = Some(bindings::twofish_setkey);
            (*alg).cra_u.cipher.cia_encrypt = Some(twofish_encrypt);
            (*alg).cra_u.cipher.cia_decrypt = Some(twofish_decrypt);
            bindings::shash_set_name(&mut *alg, c"twofish".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(&mut *alg, c"twofish-generic".as_ptr().cast());
        }
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        match unsafe { bindings::crypto_register_alg(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for TwofishCipher {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_alg(&mut *self.0) };
    }
}
