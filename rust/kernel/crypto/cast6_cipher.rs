// SPDX-License-Identifier: GPL-2.0

//! CAST6 (CAST-256) generic cipher module crate for RFC-006. Registers
//! the "cast6" cipher (driver "cast6-generic", priority 100), mirroring
//! crypto/cast6_generic.c (__cast6_setkey at :106-142, the W forward
//! octave at :77-90, __cast6_encrypt at :171-199, __cast6_decrypt at
//! :208-236, alg at :250-266), the RUST=n fallback. The four S-boxes
//! come from the shared rust/kernel/crypto/cast_common.rs port of
//! crypto/cast_common.c. The C file keeps its four EXPORT_SYMBOL_GPL
//! functions for the x86 AVX glue (arch/x86/crypto/cast6_avx_glue.c)
//! and compiles only the registration block out when
//! CONFIG_CRYPTO_CAST6_RUST is set, so the cipher registers exactly
//! once per kernel.

#[path = "cast_common.rs"]
mod cast_common;

use kernel::{bindings, prelude::*};

use cast_common::{CAST_S1, CAST_S2, CAST_S3, CAST_S4};

const CAST6_BLOCK_SIZE: usize = 16;
const CAST6_MIN_KEY_SIZE: usize = 16;
const CAST6_MAX_KEY_SIZE: usize = 32;

// Tm (crypto/cast6_generic.c:44-77), the 24 x 8 round constant table.
const TM: [[u32; 8]; 24] = [
    [
        0x5a827999u32,
        0xc95c653au32,
        0x383650dbu32,
        0xa7103c7cu32,
        0x15ea281du32,
        0x84c413beu32,
        0xf39dff5fu32,
        0x6277eb00u32,
    ],
    [
        0xd151d6a1u32,
        0x402bc242u32,
        0xaf05ade3u32,
        0x1ddf9984u32,
        0x8cb98525u32,
        0xfb9370c6u32,
        0x6a6d5c67u32,
        0xd9474808u32,
    ],
    [
        0x482133a9u32,
        0xb6fb1f4au32,
        0x25d50aebu32,
        0x94aef68cu32,
        0x0388e22du32,
        0x7262cdceu32,
        0xe13cb96fu32,
        0x5016a510u32,
    ],
    [
        0xbef090b1u32,
        0x2dca7c52u32,
        0x9ca467f3u32,
        0x0b7e5394u32,
        0x7a583f35u32,
        0xe9322ad6u32,
        0x580c1677u32,
        0xc6e60218u32,
    ],
    [
        0x35bfedb9u32,
        0xa499d95au32,
        0x1373c4fbu32,
        0x824db09cu32,
        0xf1279c3du32,
        0x600187deu32,
        0xcedb737fu32,
        0x3db55f20u32,
    ],
    [
        0xac8f4ac1u32,
        0x1b693662u32,
        0x8a432203u32,
        0xf91d0da4u32,
        0x67f6f945u32,
        0xd6d0e4e6u32,
        0x45aad087u32,
        0xb484bc28u32,
    ],
    [
        0x235ea7c9u32,
        0x9238936au32,
        0x01127f0bu32,
        0x6fec6aacu32,
        0xdec6564du32,
        0x4da041eeu32,
        0xbc7a2d8fu32,
        0x2b541930u32,
    ],
    [
        0x9a2e04d1u32,
        0x0907f072u32,
        0x77e1dc13u32,
        0xe6bbc7b4u32,
        0x5595b355u32,
        0xc46f9ef6u32,
        0x33498a97u32,
        0xa2237638u32,
    ],
    [
        0x10fd61d9u32,
        0x7fd74d7au32,
        0xeeb1391bu32,
        0x5d8b24bcu32,
        0xcc65105du32,
        0x3b3efbfeu32,
        0xaa18e79fu32,
        0x18f2d340u32,
    ],
    [
        0x87ccbee1u32,
        0xf6a6aa82u32,
        0x65809623u32,
        0xd45a81c4u32,
        0x43346d65u32,
        0xb20e5906u32,
        0x20e844a7u32,
        0x8fc23048u32,
    ],
    [
        0xfe9c1be9u32,
        0x6d76078au32,
        0xdc4ff32bu32,
        0x4b29deccu32,
        0xba03ca6du32,
        0x28ddb60eu32,
        0x97b7a1afu32,
        0x06918d50u32,
    ],
    [
        0x756b78f1u32,
        0xe4456492u32,
        0x531f5033u32,
        0xc1f93bd4u32,
        0x30d32775u32,
        0x9fad1316u32,
        0x0e86feb7u32,
        0x7d60ea58u32,
    ],
    [
        0xec3ad5f9u32,
        0x5b14c19au32,
        0xc9eead3bu32,
        0x38c898dcu32,
        0xa7a2847du32,
        0x167c701eu32,
        0x85565bbfu32,
        0xf4304760u32,
    ],
    [
        0x630a3301u32,
        0xd1e41ea2u32,
        0x40be0a43u32,
        0xaf97f5e4u32,
        0x1e71e185u32,
        0x8d4bcd26u32,
        0xfc25b8c7u32,
        0x6affa468u32,
    ],
    [
        0xd9d99009u32,
        0x48b37baau32,
        0xb78d674bu32,
        0x266752ecu32,
        0x95413e8du32,
        0x041b2a2eu32,
        0x72f515cfu32,
        0xe1cf0170u32,
    ],
    [
        0x50a8ed11u32,
        0xbf82d8b2u32,
        0x2e5cc453u32,
        0x9d36aff4u32,
        0x0c109b95u32,
        0x7aea8736u32,
        0xe9c472d7u32,
        0x589e5e78u32,
    ],
    [
        0xc7784a19u32,
        0x365235bau32,
        0xa52c215bu32,
        0x14060cfcu32,
        0x82dff89du32,
        0xf1b9e43eu32,
        0x6093cfdfu32,
        0xcf6dbb80u32,
    ],
    [
        0x3e47a721u32,
        0xad2192c2u32,
        0x1bfb7e63u32,
        0x8ad56a04u32,
        0xf9af55a5u32,
        0x68894146u32,
        0xd7632ce7u32,
        0x463d1888u32,
    ],
    [
        0xb5170429u32,
        0x23f0efcau32,
        0x92cadb6bu32,
        0x01a4c70cu32,
        0x707eb2adu32,
        0xdf589e4eu32,
        0x4e3289efu32,
        0xbd0c7590u32,
    ],
    [
        0x2be66131u32,
        0x9ac04cd2u32,
        0x099a3873u32,
        0x78742414u32,
        0xe74e0fb5u32,
        0x5627fb56u32,
        0xc501e6f7u32,
        0x33dbd298u32,
    ],
    [
        0xa2b5be39u32,
        0x118fa9dau32,
        0x8069957bu32,
        0xef43811cu32,
        0x5e1d6cbdu32,
        0xccf7585eu32,
        0x3bd143ffu32,
        0xaaab2fa0u32,
    ],
    [
        0x19851b41u32,
        0x885f06e2u32,
        0xf738f283u32,
        0x6612de24u32,
        0xd4ecc9c5u32,
        0x43c6b566u32,
        0xb2a0a107u32,
        0x217a8ca8u32,
    ],
    [
        0x90547849u32,
        0xff2e63eau32,
        0x6e084f8bu32,
        0xdce23b2cu32,
        0x4bbc26cdu32,
        0xba96126eu32,
        0x296ffe0fu32,
        0x9849e9b0u32,
    ],
    [
        0x0723d551u32,
        0x75fdc0f2u32,
        0xe4d7ac93u32,
        0x53b19834u32,
        0xc28b83d5u32,
        0x31656f76u32,
        0xa03f5b17u32,
        0x0f1946b8u32,
    ],
];

// Tr (crypto/cast6_generic.c:79-86), the 4 x 8 rotation table.
const TR: [[u8; 8]; 4] = [
    [
        0x13u8, 0x04u8, 0x15u8, 0x06u8, 0x17u8, 0x08u8, 0x19u8, 0x0au8,
    ],
    [
        0x1bu8, 0x0cu8, 0x1du8, 0x0eu8, 0x1fu8, 0x10u8, 0x01u8, 0x12u8,
    ],
    [
        0x03u8, 0x14u8, 0x05u8, 0x16u8, 0x07u8, 0x18u8, 0x09u8, 0x1au8,
    ],
    [
        0x0bu8, 0x1cu8, 0x0du8, 0x1eu8, 0x0fu8, 0x00u8, 0x11u8, 0x02u8,
    ],
];

// F1 (crypto/cast6_generic.c:24-25): I = rol32(m + d, r), then
// (s1[I >> 24] ^ s2[(I >> 16) & 0xff]) - s3[(I >> 8) & 0xff] + s4[I & 0xff].
fn f1(d: u32, r: u8, m: u32) -> u32 {
    let i = m.wrapping_add(d).rotate_left(u32::from(r));
    let b = i.to_be_bytes();
    (CAST_S1[b[0] as usize] ^ CAST_S2[b[1] as usize])
        .wrapping_sub(CAST_S3[b[2] as usize])
        .wrapping_add(CAST_S4[b[3] as usize])
}

// F2 (crypto/cast6_generic.c:26-27): I = rol32(m ^ d, r), then
// (s1[I >> 24] - s2[(I >> 16) & 0xff]) + s3[(I >> 8) & 0xff] ^ s4[I & 0xff].
fn f2(d: u32, r: u8, m: u32) -> u32 {
    let i = (m ^ d).rotate_left(u32::from(r));
    let b = i.to_be_bytes();
    (CAST_S1[b[0] as usize].wrapping_sub(CAST_S2[b[1] as usize]))
        .wrapping_add(CAST_S3[b[2] as usize])
        ^ CAST_S4[b[3] as usize]
}

// F3 (crypto/cast6_generic.c:28-30): I = rol32(m - d, r), then
// (s1[I >> 24] + s2[(I >> 16) & 0xff]) ^ s3[(I >> 8) & 0xff] - s4[I & 0xff].
fn f3(d: u32, r: u8, m: u32) -> u32 {
    let i = m.wrapping_sub(d).rotate_left(u32::from(r));
    let b = i.to_be_bytes();
    (CAST_S1[b[0] as usize].wrapping_add(CAST_S2[b[1] as usize]) ^ CAST_S3[b[2] as usize])
        .wrapping_sub(CAST_S4[b[3] as usize])
}

// The W forward octave (crypto/cast6_generic.c:78-89), one of the 24
// key schedule rounds.
fn w(key: &mut [u32; 8], i: usize) {
    key[6] ^= f1(key[7], TR[i % 4][0], TM[i][0]);
    key[5] ^= f2(key[6], TR[i % 4][1], TM[i][1]);
    key[4] ^= f3(key[5], TR[i % 4][2], TM[i][2]);
    key[3] ^= f1(key[4], TR[i % 4][3], TM[i][3]);
    key[2] ^= f2(key[3], TR[i % 4][4], TM[i][4]);
    key[1] ^= f3(key[2], TR[i % 4][5], TM[i][5]);
    key[0] ^= f1(key[1], TR[i % 4][6], TM[i][6]);
    key[7] ^= f2(key[0], TR[i % 4][7], TM[i][7]);
}

// The Q forward quad round (crypto/cast6_generic.c:145-152).
fn q(block: &mut [u32; 4], kr: &[u8; 4], km: &[u32; 4]) {
    block[2] ^= f1(block[3], kr[0], km[0]);
    block[1] ^= f2(block[2], kr[1], km[1]);
    block[0] ^= f3(block[1], kr[2], km[2]);
    block[3] ^= f1(block[0], kr[3], km[3]);
}

// The QBAR reverse quad round (crypto/cast6_generic.c:155-162).
fn qbar(block: &mut [u32; 4], kr: &[u8; 4], km: &[u32; 4]) {
    block[3] ^= f1(block[0], kr[3], km[3]);
    block[0] ^= f3(block[1], kr[2], km[2]);
    block[1] ^= f2(block[2], kr[1], km[1]);
    block[2] ^= f1(block[3], kr[0], km[0]);
}

// The Q round block I/O (crypto/cast6_generic.c:176-179, 194-197).
fn read_block(inbuf: *const u8) -> [u32; 4] {
    let mut block = [0u32; 4];
    for (i, b) in block.iter_mut().enumerate() {
        // SAFETY: the caller holds CAST6_BLOCK_SIZE readable bytes at inbuf.
        *b = u32::from_be_bytes(unsafe {
            core::ptr::read_unaligned(inbuf.add(4 * i).cast::<[u8; 4]>())
        });
    }
    block
}

fn write_block(outbuf: *mut u8, block: &[u32; 4]) {
    // SAFETY: the caller holds CAST6_BLOCK_SIZE writable bytes at outbuf.
    let outbuf = unsafe { core::slice::from_raw_parts_mut(outbuf, CAST6_BLOCK_SIZE) };
    for (i, b) in block.iter().enumerate() {
        outbuf[4 * i..4 * i + 4].copy_from_slice(&b.to_be_bytes());
    }
}

unsafe extern "C" fn cast6_setkey(
    tfm: *mut bindings::crypto_tfm,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // __cast6_setkey (crypto/cast6_generic.c:106-142): reject a key
    // length that is not a multiple of four bytes, and one above the
    // 32-byte padded key (the core gates key_len by cia_min/max_keysize,
    // crypto/cipher.c:48; the direct-call guard keeps the copy below
    // in bounds instead of panicking, RFC-006 section 3.3).
    if key_len % 4 != 0 || key_len > CAST6_MAX_KEY_SIZE as c_uint {
        return EINVAL.to_errno();
    }
    // SAFETY: in_key holds key_len readable bytes; the core gates key_len
    // by cia_min/max_keysize (crypto/cipher.c:48), so key_len fits the
    // 32-byte padded key below.
    let in_key = unsafe { core::slice::from_raw_parts(in_key, key_len as usize) };
    // memcpy_and_pad (crypto/cast6_generic.c:111): copy key_len bytes and
    // zero-fill the rest of the 32-byte padded key.
    let mut p_key = [0u8; CAST6_MAX_KEY_SIZE];
    p_key[..key_len as usize].copy_from_slice(in_key);
    // key[0]..key[7] = be32_to_cpu(p_key[0..7]) (crypto/cast6_generic.c:113-120).
    let mut key = [0u32; 8];
    for (i, k) in key.iter_mut().enumerate() {
        *k = u32::from_be_bytes(p_key[4 * i..4 * i + 4].try_into().unwrap());
    }
    // SAFETY: tfm owns a ctx area of cra_ctxsize bytes, the struct
    // cast6_ctx layout (include/crypto/cast6.h). One mutable binding for
    // the whole ctx keeps the field writes in place.
    let ctx: &mut bindings::cast6_ctx =
        unsafe { &mut *bindings::crypto_tfm_ctx(tfm).cast::<bindings::cast6_ctx>() };
    for i in 0..12 {
        w(&mut key, 2 * i);
        w(&mut key, 2 * i + 1);
        // Each round stores four Kr bytes and four Km words
        // (crypto/cast6_generic.c:125-134).
        ctx.Kr[i][0] = (key[0] & 0x1f) as u8;
        ctx.Kr[i][1] = (key[2] & 0x1f) as u8;
        ctx.Kr[i][2] = (key[4] & 0x1f) as u8;
        ctx.Kr[i][3] = (key[6] & 0x1f) as u8;
        ctx.Km[i][0] = key[7];
        ctx.Km[i][1] = key[5];
        ctx.Km[i][2] = key[3];
        ctx.Km[i][3] = key[1];
    }
    0
}

unsafe extern "C" fn cast6_encrypt(
    tfm: *mut bindings::crypto_tfm,
    outbuf: *mut u8,
    inbuf: *const u8,
) {
    // cast6_encrypt (crypto/cast6_generic.c:203-206).
    // SAFETY: tfm ctx was written by cast6_setkey; the read-only use here
    // matches the C.
    let c: &bindings::cast6_ctx =
        unsafe { &*bindings::crypto_tfm_ctx(tfm).cast::<bindings::cast6_ctx>() };
    let mut block = read_block(inbuf);
    // Six forward quad rounds with Km[0..5], six reverse quad rounds
    // with Km[6..11] (crypto/cast6_generic.c:181-192).
    for i in 0..6 {
        q(&mut block, &c.Kr[i], &c.Km[i]);
    }
    for i in 6..12 {
        qbar(&mut block, &c.Kr[i], &c.Km[i]);
    }
    write_block(outbuf, &block);
}

unsafe extern "C" fn cast6_decrypt(
    tfm: *mut bindings::crypto_tfm,
    outbuf: *mut u8,
    inbuf: *const u8,
) {
    // cast6_decrypt (crypto/cast6_generic.c:245-248).
    // SAFETY: tfm ctx was written by cast6_setkey; the read-only use here
    // matches the C.
    let c = unsafe { &*bindings::crypto_tfm_ctx(tfm).cast::<bindings::cast6_ctx>() };
    let mut block = read_block(inbuf);
    // The reversed round order of cast6_decrypt (crypto/cast6_generic.c:216-232):
    // forward quad rounds Km[11..6], reverse quad rounds Km[5..0].
    for i in (0..6).rev() {
        q(&mut block, &c.Kr[6 + i], &c.Km[6 + i]);
    }
    for i in (0..6).rev() {
        qbar(&mut block, &c.Kr[i], &c.Km[i]);
    }
    write_block(outbuf, &block);
}

module! {
    type: Cast6Cipher,
    name: "cast6_cipher",
    authors: ["Rust for Linux Contributors"],
    description: "CAST6 (CAST-256) Cipher Algorithm (Rust)",
    license: "GPL",
    alias: ["cast6", "crypto-cast6", "cast6-generic", "crypto-cast6-generic"],
}

struct Cast6Cipher(KBox<bindings::crypto_alg>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for Cast6Cipher {}
// SAFETY: after registration only the crypto core mutates the alg; drop is the
// sole unregister path.
unsafe impl Sync for Cast6Cipher {}

impl kernel::Module for Cast6Cipher {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid crypto_alg; every field we use is set below.
        let z = unsafe { core::mem::zeroed::<bindings::crypto_alg>() };
        let mut alg = KBox::new(z, GFP_KERNEL)?;
        unsafe {
            // alg fields (crypto/cast6_generic.c:250-266); the rest keeps the
            // zero value, matching the C initializer.
            (*alg).cra_flags = bindings::CRYPTO_ALG_TYPE_CIPHER;
            (*alg).cra_blocksize = CAST6_BLOCK_SIZE as c_uint;
            (*alg).cra_ctxsize = size_of::<bindings::cast6_ctx>() as c_uint;
            (*alg).cra_priority = 100;
            // module.as_ptr() is NULL when builtin; the crypto core tolerates
            // NULL (crypto_check_module_sig, crypto/algapi.c:25-30), and a
            // builtin module cannot unload.
            (*alg).cra_module = module.as_ptr();
            let cipher = &mut (*alg).cra_u.cipher;
            cipher.cia_min_keysize = CAST6_MIN_KEY_SIZE as c_uint;
            cipher.cia_max_keysize = CAST6_MAX_KEY_SIZE as c_uint;
            cipher.cia_setkey = Some(cast6_setkey);
            cipher.cia_encrypt = Some(cast6_encrypt);
            cipher.cia_decrypt = Some(cast6_decrypt);
            bindings::shash_set_name(&mut *alg, c"cast6".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(&mut *alg, c"cast6-generic".as_ptr().cast());
        }
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        match unsafe { bindings::crypto_register_alg(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for Cast6Cipher {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_alg(&mut *self.0) };
    }
}
