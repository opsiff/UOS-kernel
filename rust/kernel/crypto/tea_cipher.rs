// SPDX-License-Identifier: GPL-2.0

//! TEA, XTEA and XETA cipher module crate for RFC-006. Registers the "tea",
//! "xtea" and "xeta" ciphers (driver names "tea-generic", "xtea-generic" and
//! "xeta-generic"), mirroring crypto/tea.c (tea_setkey at :42-54, tea_encrypt
//! and tea_decrypt at :56-108, the MODULE_ALIAS_CRYPTO lines at :254-256), the
//! RUST=n fallback.
use kernel::{bindings, prelude::*};

module! {
    type: TeaCipher,
    name: "tea_cipher",
    authors: ["Rust for Linux Contributors"],
    description: "TEA, XTEA & XETA Cryptographic Algorithms (Rust)",
    license: "GPL",
    alias: ["tea", "crypto-tea", "xtea", "crypto-xtea", "xeta", "crypto-xeta"],
}

// Fixed key and block sizes shared by the three variants (crypto/tea.c:24-32).
const KEY_SIZE: u32 = 16;
const BLOCK_SIZE: u32 = 8;
const ROUNDS: u32 = 32;
const DELTA: u32 = 0x9e37_79b9;

// The tfm context, u32 KEY[4] (struct tea_ctx, crypto/tea.c:34-40). tea_ctx
// is file-local in the C source, so bindgen cannot see it and the 16-byte
// layout is mirrored here.
#[repr(C)]
struct Ctx {
    key: [u32; 4],
}

fn read_block(src: *const u8) -> (u32, u32) {
    // SAFETY: src holds BLOCK_SIZE readable bytes, the crypto core contract
    // for the cipher callbacks (one full block, possibly unaligned).
    unsafe {
        let y = u32::from_le_bytes(core::ptr::read_unaligned(src.cast::<[u8; 4]>()));
        let z = u32::from_le_bytes(core::ptr::read_unaligned(src.add(4).cast::<[u8; 4]>()));
        (y, z)
    }
}

fn write_block(dst: *mut u8, y: u32, z: u32) {
    // SAFETY: dst holds BLOCK_SIZE writable bytes, the crypto core contract.
    unsafe {
        core::ptr::write_unaligned(dst.cast::<[u8; 4]>(), y.to_le_bytes());
        core::ptr::write_unaligned(dst.add(4).cast::<[u8; 4]>(), z.to_le_bytes());
    }
}

unsafe extern "C" fn setkey(
    tfm: *mut bindings::crypto_tfm,
    key: *const u8,
    keylen: c_uint,
) -> c_int {
    // The C setkey reads the key without checking (crypto/tea.c:42-54); the
    // core checks keylen against cia_min/max_keysize first (crypto/cipher.c).
    // This check is defensive: it keeps a direct call with a short key from
    // reading out of bounds (landmine L7, no panic).
    if keylen != KEY_SIZE as c_uint {
        return EINVAL.to_errno();
    }
    // SAFETY: key holds KEY_SIZE readable bytes per the check above.
    let le = unsafe { core::ptr::read_unaligned(key.cast::<[u8; 16]>()) };
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<Ctx>();
    // SAFETY: ctx belongs to this tfm; the core serializes setkey against use
    // of the tfm, and the callbacks only read the key afterwards.
    unsafe {
        (*ctx).key = [
            u32::from_le_bytes([le[0], le[1], le[2], le[3]]),
            u32::from_le_bytes([le[4], le[5], le[6], le[7]]),
            u32::from_le_bytes([le[8], le[9], le[10], le[11]]),
            u32::from_le_bytes([le[12], le[13], le[14], le[15]]),
        ];
    }
    0
}

unsafe extern "C" fn tea_encrypt(tfm: *mut bindings::crypto_tfm, dst: *mut u8, src: *const u8) {
    // SAFETY: the ctx key was set by setkey; encrypt/decrypt only read it.
    let key = unsafe { (*bindings::crypto_tfm_ctx(tfm).cast::<Ctx>()).key };
    let (mut y, mut z) = read_block(src);
    let mut sum: u32 = 0;
    for _ in 0..ROUNDS {
        sum = sum.wrapping_add(DELTA);
        y = y.wrapping_add(
            z.wrapping_shl(4).wrapping_add(key[0])
                ^ z.wrapping_add(sum)
                ^ z.wrapping_shr(5).wrapping_add(key[1]),
        );
        z = z.wrapping_add(
            y.wrapping_shl(4).wrapping_add(key[2])
                ^ y.wrapping_add(sum)
                ^ y.wrapping_shr(5).wrapping_add(key[3]),
        );
    }
    write_block(dst, y, z);
}

unsafe extern "C" fn tea_decrypt(tfm: *mut bindings::crypto_tfm, dst: *mut u8, src: *const u8) {
    // SAFETY: as in tea_encrypt.
    let key = unsafe { (*bindings::crypto_tfm_ctx(tfm).cast::<Ctx>()).key };
    let (mut y, mut z) = read_block(src);
    let mut sum = DELTA.wrapping_shl(5); // TEA_DELTA << 5 (crypto/tea.c:96)
    for _ in 0..ROUNDS {
        z = z.wrapping_sub(
            y.wrapping_shl(4).wrapping_add(key[2])
                ^ y.wrapping_add(sum)
                ^ y.wrapping_shr(5).wrapping_add(key[3]),
        );
        y = y.wrapping_sub(
            z.wrapping_shl(4).wrapping_add(key[0])
                ^ z.wrapping_add(sum)
                ^ z.wrapping_shr(5).wrapping_add(key[1]),
        );
        sum = sum.wrapping_sub(DELTA);
    }
    write_block(dst, y, z);
}

unsafe extern "C" fn xtea_encrypt(tfm: *mut bindings::crypto_tfm, dst: *mut u8, src: *const u8) {
    // SAFETY: as in tea_encrypt.
    let key = unsafe { (*bindings::crypto_tfm_ctx(tfm).cast::<Ctx>()).key };
    let (mut y, mut z) = read_block(src);
    let mut sum: u32 = 0;
    let limit = DELTA.wrapping_mul(ROUNDS);
    while sum != limit {
        y = y.wrapping_add(
            (z.wrapping_shl(4) ^ z.wrapping_shr(5)).wrapping_add(z)
                ^ sum.wrapping_add(key[(sum & 3) as usize]),
        );
        sum = sum.wrapping_add(DELTA);
        z = z.wrapping_add(
            (y.wrapping_shl(4) ^ y.wrapping_shr(5)).wrapping_add(y)
                ^ sum.wrapping_add(key[((sum >> 11) & 3) as usize]),
        );
    }
    write_block(dst, y, z);
}

unsafe extern "C" fn xtea_decrypt(tfm: *mut bindings::crypto_tfm, dst: *mut u8, src: *const u8) {
    // SAFETY: as in tea_encrypt.
    let key = unsafe { (*bindings::crypto_tfm_ctx(tfm).cast::<Ctx>()).key };
    let (mut y, mut z) = read_block(src);
    let mut sum = DELTA.wrapping_mul(ROUNDS);
    while sum != 0 {
        z = z.wrapping_sub(
            (y.wrapping_shl(4) ^ y.wrapping_shr(5)).wrapping_add(y)
                ^ sum.wrapping_add(key[((sum >> 11) & 3) as usize]),
        );
        sum = sum.wrapping_sub(DELTA);
        y = y.wrapping_sub(
            (z.wrapping_shl(4) ^ z.wrapping_shr(5)).wrapping_add(z)
                ^ sum.wrapping_add(key[(sum & 3) as usize]),
        );
    }
    write_block(dst, y, z);
}

unsafe extern "C" fn xeta_encrypt(tfm: *mut bindings::crypto_tfm, dst: *mut u8, src: *const u8) {
    // SAFETY: as in tea_encrypt.
    let key = unsafe { (*bindings::crypto_tfm_ctx(tfm).cast::<Ctx>()).key };
    let (mut y, mut z) = read_block(src);
    let mut sum: u32 = 0;
    let limit = DELTA.wrapping_mul(ROUNDS);
    while sum != limit {
        y = y.wrapping_add(
            (z.wrapping_shl(4) ^ z.wrapping_shr(5))
                .wrapping_add(z ^ sum)
                .wrapping_add(key[(sum & 3) as usize]),
        );
        sum = sum.wrapping_add(DELTA);
        z = z.wrapping_add(
            (y.wrapping_shl(4) ^ y.wrapping_shr(5))
                .wrapping_add(y ^ sum)
                .wrapping_add(key[((sum >> 11) & 3) as usize]),
        );
    }
    write_block(dst, y, z);
}

unsafe extern "C" fn xeta_decrypt(tfm: *mut bindings::crypto_tfm, dst: *mut u8, src: *const u8) {
    // SAFETY: as in tea_encrypt.
    let key = unsafe { (*bindings::crypto_tfm_ctx(tfm).cast::<Ctx>()).key };
    let (mut y, mut z) = read_block(src);
    let mut sum = DELTA.wrapping_mul(ROUNDS);
    while sum != 0 {
        z = z.wrapping_sub(
            (y.wrapping_shl(4) ^ y.wrapping_shr(5))
                .wrapping_add(y ^ sum)
                .wrapping_add(key[((sum >> 11) & 3) as usize]),
        );
        sum = sum.wrapping_sub(DELTA);
        y = y.wrapping_sub(
            (z.wrapping_shl(4) ^ z.wrapping_shr(5))
                .wrapping_add(z ^ sum)
                .wrapping_add(key[(sum & 3) as usize]),
        );
    }
    write_block(dst, y, z);
}

fn fill_alg(
    alg: &mut bindings::crypto_alg,
    name: &CStr,
    driver: &CStr,
    encrypt: unsafe extern "C" fn(*mut bindings::crypto_tfm, *mut u8, *const u8),
    decrypt: unsafe extern "C" fn(*mut bindings::crypto_tfm, *mut u8, *const u8),
) {
    alg.cra_flags = bindings::CRYPTO_ALG_TYPE_CIPHER;
    alg.cra_blocksize = BLOCK_SIZE as c_uint;
    alg.cra_ctxsize = size_of::<Ctx>() as c_uint;
    alg.cra_priority = 0;
    alg.cra_u.cipher.cia_min_keysize = KEY_SIZE as c_uint;
    alg.cra_u.cipher.cia_max_keysize = KEY_SIZE as c_uint;
    alg.cra_u.cipher.cia_setkey = Some(setkey);
    alg.cra_u.cipher.cia_encrypt = Some(encrypt);
    alg.cra_u.cipher.cia_decrypt = Some(decrypt);
    // SAFETY: the helpers strscpy name and driver into the
    // CRYPTO_MAX_ALG_NAME-sized arrays; both literals fit.
    unsafe {
        bindings::shash_set_name(alg, name.to_bytes_with_nul().as_ptr());
        bindings::shash_set_driver_name(alg, driver.as_ptr().cast());
    }
}

struct TeaCipher(KBox<[bindings::crypto_alg; 3]>);

// SAFETY: the array has a stable heap address and never moves after
// registration; the crypto core holds the pointers; only drop unregisters it.
unsafe impl Send for TeaCipher {}
// SAFETY: after registration only the crypto core mutates the algs; drop is
// the sole unregister path.
unsafe impl Sync for TeaCipher {}

impl kernel::Module for TeaCipher {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields valid crypto_alg values; every field the
        // crypto core reads is set through fill_alg and the assignments below.
        let a0 = unsafe { core::mem::zeroed::<bindings::crypto_alg>() };
        let a1 = unsafe { core::mem::zeroed::<bindings::crypto_alg>() };
        let a2 = unsafe { core::mem::zeroed::<bindings::crypto_alg>() };
        let mut algs = KBox::new([a0, a1, a2], GFP_KERNEL)?;
        fill_alg(
            &mut algs[0],
            c"tea",
            c"tea-generic",
            tea_encrypt,
            tea_decrypt,
        );
        fill_alg(
            &mut algs[1],
            c"xtea",
            c"xtea-generic",
            xtea_encrypt,
            xtea_decrypt,
        );
        fill_alg(
            &mut algs[2],
            c"xeta",
            c"xeta-generic",
            xeta_encrypt,
            xeta_decrypt,
        );
        // module.as_ptr() is NULL when builtin (macros/module.rs:519-522);
        // try_module_get(NULL) succeeds (kernel/module/main.c:947-957) and
        // crypto_check_module_sig guards NULL (crypto/algapi.c:27), so the core
        // tolerates a NULL owner; builtin cannot unload.
        algs[0].cra_module = module.as_ptr();
        algs[1].cra_module = module.as_ptr();
        algs[2].cra_module = module.as_ptr();
        // SAFETY: the boxed array has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        // A partial failure is rolled back by crypto_register_algs itself
        // (crypto/algapi.c:531-544, rollback at :537-540), so no alg survives
        // a failed init.
        match unsafe { bindings::crypto_register_algs(algs.as_mut_ptr(), 3) } {
            0 => Ok(Self(algs)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for TeaCipher {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_algs(self.0.as_mut_ptr(), 3) };
    }
}
