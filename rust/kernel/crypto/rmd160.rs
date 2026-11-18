// SPDX-License-Identifier: GPL-2.0

//! RIPEMD-160 shash module crate for RFC-004. Registers the "rmd160" shash
//! (driver "rmd160-generic"), mirroring crypto/rmd160.c (rmd160_* at :252-317,
//! MODULE_ALIAS_CRYPTO at :351), the RUST=n fallback.
use kernel::{bindings, prelude::*};

const BLOCK_SIZE: usize = 64; // RMD160_BLOCK_SIZE (crypto/ripemd.h:10)
const DIGEST_SIZE: usize = 20; // RMD160_DIGEST_SIZE (crypto/ripemd.h:9)

// Initial state RMD_H0..H4 (crypto/ripemd.h:13-18).
const H0: u32 = 0x6745_2301;
const H1: u32 = 0xefcd_ab89;
const H2: u32 = 0x98ba_dcfe;
const H3: u32 = 0x1032_5476;
const H4: u32 = 0xc3d2_e1f0;

// Round constants RMD_K1..K5 for the left lane and RMD_K6..K9, RMD_K1 for the
// right lane (crypto/ripemd.h:21-30, crypto/rmd160.c:21-27).
const K_LEFT: [u32; 5] = [
    0x0000_0000,
    0x5a82_7999,
    0x6ed9_eba1,
    0x8f1b_bcdc,
    0xa953_fd4e,
];
const K_RIGHT: [u32; 5] = [
    0x50a2_8be6,
    0x5c4d_d124,
    0x6d70_3ef3,
    0x7a6d_76e9,
    0x0000_0000,
];

// Message word order per round, left lane (crypto/rmd160.c:54-191).
const R_LEFT: [usize; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5,
    2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4,
    13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];

// Message word order per round, right lane (crypto/rmd160.c:193-245).
const R_RIGHT: [usize; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12,
    4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5,
    12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];

// Rotation amounts per round, left lane (crypto/rmd160.c:54-191).
const S_LEFT: [u32; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15,
    9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14,
    15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];

// Rotation amounts per round, right lane (crypto/rmd160.c:193-245).
const S_RIGHT: [u32; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12,
    7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14,
    6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];

// Context layout mirrors struct rmd160_ctx (crypto/rmd160.c:17-20): u64
// byte_count plus u32 state[5], 32 bytes, the C sizeof.
#[repr(C)]
struct Rmd160Ctx {
    byte_count: u64,
    state: [u32; 5],
}

// F1..F5 (crypto/rmd160.c:33-37), indexed by round / 16.
fn f(round: usize, x: u32, y: u32, z: u32) -> u32 {
    match round / 16 {
        0 => x ^ y ^ z,
        1 => z ^ (x & (y ^ z)),
        2 => (x | !y) ^ z,
        3 => y ^ (z & (x ^ y)),
        _ => x ^ (y | !z),
    }
}

// Block words as cpu-endian u32 values (le32_to_cpup in crypto/rmd160.c:40).
fn block_words(bytes: &[u8]) -> [u32; BLOCK_SIZE / 4] {
    let mut words = [0u32; BLOCK_SIZE / 4];
    for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(4)) {
        *word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    words
}

// Compression function (crypto/rmd160.c:45-246). Each ROUND of the C side
// updates the lane variables in place; the rotation below feeds the same
// values into the next round, with c rotated left by 10 per ROUND.
fn rmd160_transform(state: &mut [u32; 5], block: &[u32; BLOCK_SIZE / 4]) {
    let (mut al, mut bl, mut cl, mut dl, mut el) =
        (state[0], state[1], state[2], state[3], state[4]);
    let (mut ar, mut br, mut cr, mut dr, mut er) = (al, bl, cl, dl, el);

    for round in 0..80 {
        let t = al
            .wrapping_add(f(round, bl, cl, dl))
            .wrapping_add(block[R_LEFT[round]])
            .wrapping_add(K_LEFT[round / 16])
            .rotate_left(S_LEFT[round])
            .wrapping_add(el);
        al = el;
        el = dl;
        dl = cl.rotate_left(10);
        cl = bl;
        bl = t;

        // The right lane runs the rounds in reverse order, hence f(79 - round).
        let t = ar
            .wrapping_add(f(79 - round, br, cr, dr))
            .wrapping_add(block[R_RIGHT[round]])
            .wrapping_add(K_RIGHT[round / 16])
            .rotate_left(S_RIGHT[round])
            .wrapping_add(er);
        ar = er;
        er = dr;
        dr = cr.rotate_left(10);
        cr = br;
        br = t;
    }

    // Combine both lanes (crypto/rmd160.c:247-253).
    let t = state[1].wrapping_add(cl).wrapping_add(dr);
    state[1] = state[2].wrapping_add(dl).wrapping_add(er);
    state[2] = state[3].wrapping_add(el).wrapping_add(ar);
    state[3] = state[4].wrapping_add(al).wrapping_add(br);
    state[4] = state[0].wrapping_add(bl).wrapping_add(cr);
    state[0] = t;
}

// Consume whole blocks from data, return the unconsumed tail length
// (crypto/rmd160.c:267-286). The C side is a do-while: it always reads one
// 64-byte block, which overreads when len < 64. Under the BLOCK_ONLY contract
// the core only calls update with len >= BLOCK_SIZE (crypto/shash.c
// crypto_shash_finup), where do-while and the loop below agree; for the
// contract-violating len < 64 the Rust port returns the tail untouched instead
// of reading out of bounds (see commit message).
fn rmd160_update_state(ctx: &mut Rmd160Ctx, data: &[u8]) -> usize {
    let remain = data.len() & (BLOCK_SIZE - 1);
    ctx.byte_count = ctx.byte_count.wrapping_add((data.len() - remain) as u64);

    let mut offset = 0;
    while offset + BLOCK_SIZE <= data.len() {
        rmd160_transform(
            &mut ctx.state,
            &block_words(&data[offset..offset + BLOCK_SIZE]),
        );
        offset += BLOCK_SIZE;
    }
    remain
}

// Pad the tail, finalize and write the digest (crypto/rmd160.c:288-317).
// bit_offset is the u64 word index of the length field: 7, or 15 once the
// tail reaches 56 bytes and the length moves into the second block.
fn rmd160_finup_state(ctx: &mut Rmd160Ctx, tail: &[u8], out: &mut [u8; DIGEST_SIZE]) {
    ctx.byte_count = ctx.byte_count.wrapping_add(tail.len() as u64);

    let bit_offset = if tail.len() >= (BLOCK_SIZE / 8 - 1) * 8 {
        2 * (BLOCK_SIZE / 8) - 1
    } else {
        BLOCK_SIZE / 8 - 1
    };
    let mut block = [0u8; 2 * BLOCK_SIZE];
    block[..tail.len()].copy_from_slice(tail);
    block[tail.len()] = 0x80;
    block[bit_offset * 8..bit_offset * 8 + 8].copy_from_slice(&(ctx.byte_count << 3).to_le_bytes());

    rmd160_transform(&mut ctx.state, &block_words(&block[..BLOCK_SIZE]));
    if bit_offset > BLOCK_SIZE / 8 {
        rmd160_transform(&mut ctx.state, &block_words(&block[BLOCK_SIZE..]));
    }

    // Store the state little-endian (cpu_to_le32p in crypto/rmd160.c:314-316).
    for (i, word) in ctx.state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
}

module! {
    type: Rmd160Shash,
    name: "rmd160_shash",
    authors: ["Rust for Linux Contributors"],
    description: "RIPEMD-160 Message Digest (Rust)",
    license: "GPL",
    alias: ["rmd160", "crypto-rmd160"],
}

unsafe extern "C" fn rmd160_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc is owned by this operation; the ctx area is at least
    // size_of::<Rmd160Ctx>() bytes (descsize in init below).
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<Rmd160Ctx>();
    unsafe {
        *ctx = Rmd160Ctx {
            byte_count: 0,
            state: [H0, H1, H2, H3, H4],
        };
    }
    0
}

unsafe extern "C" fn rmd160_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    // SAFETY: desc is owned by this operation; ctx points to its state.
    let ctx = unsafe { &mut *bindings::shash_desc_ctx(desc).cast::<Rmd160Ctx>() };
    let data = if len == 0 {
        &[]
    } else {
        // SAFETY: data holds `len` readable bytes.
        unsafe { core::slice::from_raw_parts(data, len as usize) }
    };
    rmd160_update_state(ctx, data) as c_int
}

unsafe extern "C" fn rmd160_finup(
    desc: *mut bindings::shash_desc,
    src: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: desc is owned by this operation; ctx points to its state.
    let ctx = unsafe { &mut *bindings::shash_desc_ctx(desc).cast::<Rmd160Ctx>() };
    // The core can pass src == NULL when len == 0 (crypto_shash_final routes
    // through crypto_shash_finup, include/crypto/hash.h:1015-1018).
    let src = if len == 0 {
        &[]
    } else {
        // SAFETY: src holds `len` readable bytes.
        unsafe { core::slice::from_raw_parts(src, len as usize) }
    };
    let mut digest = [0u8; DIGEST_SIZE];
    rmd160_finup_state(ctx, src, &mut digest);
    // SAFETY: out holds DIGEST_SIZE writable bytes.
    unsafe { core::ptr::write_unaligned(out.cast::<[u8; DIGEST_SIZE]>(), digest) };
    0
}

struct Rmd160Shash(KBox<bindings::shash_alg>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for Rmd160Shash {}
// SAFETY: after registration only the crypto core mutates the alg; drop is the
// sole unregister path.
unsafe impl Sync for Rmd160Shash {}

// CRYPTO_AHASH_ALG_BLOCK_ONLY (include/crypto/internal/hash.h:25) is not in
// the bindings (internal header): the core buffers partial blocks and only
// calls update with whole blocks (crypto/shash.c crypto_shash_finup), which
// is the contract rmd160_update_state relies on.
const BLOCK_ONLY: u32 = 0x0100_0000;

impl kernel::Module for Rmd160Shash {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
        let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
        let mut alg = KBox::new(z, GFP_KERNEL)?;
        alg.init = Some(rmd160_init);
        alg.update = Some(rmd160_update);
        alg.finup = Some(rmd160_finup);
        alg.descsize = size_of::<Rmd160Ctx>() as c_uint;
        // SAFETY: shash_alg_halg returns the common hash part of alg.
        let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
        unsafe {
            (*halg).digestsize = DIGEST_SIZE as c_uint;
            // C side leaves cra_priority at 0 (crypto/rmd160.c:320-331).
            (*halg).base.cra_priority = 0;
            (*halg).base.cra_flags = BLOCK_ONLY;
            (*halg).base.cra_blocksize = BLOCK_SIZE as c_uint;
            // C side leaves cra_ctxsize at 0 and sets no cra_init: the state
            // lives in the desc context (crypto/rmd160.c:320-331).
            (*halg).base.cra_ctxsize = 0;
            // module.as_ptr() is NULL when builtin (macros/module.rs:519-522); the
            // crypto core tolerates NULL (crypto/algapi.c:21-26), builtin cannot unload.
            (*halg).base.cra_module = module.as_ptr();
            bindings::shash_set_name(&mut (*halg).base, c"rmd160".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(&mut (*halg).base, c"rmd160-generic".as_ptr().cast());
        }
        // final_ and setkey stay NULL like the C side (crypto/rmd160.c:320-331):
        // crypto_shash_final routes through finup (include/crypto/hash.h:1015-1018)
        // and shash_prepare_alg installs shash_no_setkey for setkey.
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        match unsafe { bindings::crypto_register_shash(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for Rmd160Shash {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_shash(&mut *self.0) };
    }
}
