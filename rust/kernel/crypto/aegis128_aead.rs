// SPDX-License-Identifier: GPL-2.0

//! AEGIS-128 AEAD module crate, the RFC-008 track-0 pilot (two-state
//! replacement of the generic part of crypto/aegis128-core.c).
//!
//! Registers the "aegis128" aead with the "aegis128-generic" driver name
//! (priority 100), mirroring crypto/aegis128-core.c (generic alg at
//! :504-520, module init and exit at :540-570), the RUST=n fallback. The
//! round function crypto_aegis_aesenc (crypto/aegis.h:60-77) is
//! reimplemented in Rust and reads the shared aes_enc_tab S-box table
//! (include/crypto/aes.h:424) read-only through the generated bindings,
//! so the CONFIG_RUST=y execution path carries no C business logic.
//! crypto/aegis128-core.c has no EXPORT_SYMBOL lines and no in-tree
//! production consumer allocates this aead by name, so the whole
//! registration moves to Rust and the C object is simply not built
//! when CONFIG_CRYPTO_AEGIS128_RUST is set (crypto/Makefile $(if)
//! line, the RFC-008 section 3.1 shape).
//!
//! # Removal path
//!
//! The C file can be deleted once nothing references it in the
//! CONFIG_RUST=n configuration. Each criterion is rerunnable on the tree:
//!
//! 1. No consumer left: crypto/aegis128-core.c registers the aead
//!    consumed only through the crypto API name (testmgr entry
//!    "aegis128" and tcrypt speed mode), which the Rust module already
//!    serves under CONFIG_RUST=y.
//! 2. The object is no longer built: the crypto/Makefile aegis128.o
//!    $(if) line must print nothing once CONFIG_CRYPTO_AEGIS128_RUST is
//!    the only path.
//! 3. MODULE_ALIAS_CRYPTO lines in crypto/aegis128-core.c are carried by
//!    this module's alias list, so out-of-tree autoload by name still
//!    works.
//!
//! # Divergence from C
//!
//! 1. The scatterlist walk is the crypto core API
//!    (skcipher_walk_aead_encrypt, skcipher_walk_aead_decrypt,
//!    skcipher_walk_done, the scatterwalk helpers), called through the
//!    generated bindings with the same arguments and the same loop shape
//!    as C, so there is no behavioral divergence in the walk logic
//!    itself.
//! 2. The AES round function is reimplemented here and reads the same
//!    aes_enc_tab table the C inline uses, so the round output is
//!    identical.
//! 3. The architecture-accelerated NEON path does not exist in Rust
//!    (RFC-008 section 2, case A): under CONFIG_RUST=y the whole C module
//!    is not built, so arm and arm64 lose aegis128-simd. The x86 aesni
//!    module is independent and unaffected. Under RUST=n the C file stays
//!    untouched.
//!
//! # Why the C file keeps the algorithm as fallback
//!
//! crypto/aegis128-core.c is the CONFIG_RUST=n implementation of the same
//! algorithm. The two-state shape (L0031/L0032) keeps the C source until
//! the RUST=n configuration no longer needs it; the Rust module only
//! exists under RUST=y and behind the CRYPTO_AEGIS128_RUST symbol.

use core::ffi::c_int;
use core::ffi::c_uint;

use kernel::alloc::KBox;
use kernel::bindings;
use kernel::error::Error;
use kernel::prelude::*;
use kernel::ThisModule;

module! {
    type: Aegis128,
    name: "aegis128_aead",
    authors: ["Rust for Linux Contributors"],
    description: "AEGIS-128 AEAD algorithm (Rust)",
    license: "GPL",
    alias: [
        "aegis128",
        "crypto-aegis128",
        "aegis128-generic",
        "crypto-aegis128-generic",
    ],
}

/// AEGIS128_NONCE_SIZE (crypto/aegis128-core.c:25).
const NONCE_SIZE: usize = 16;
/// AEGIS128_STATE_BLOCKS (crypto/aegis128-core.c:26).
const STATE_BLOCKS: usize = 5;
/// AEGIS128_KEY_SIZE (crypto/aegis128-core.c:27).
const KEY_SIZE: usize = 16;
/// AEGIS128_MIN_AUTH_SIZE (crypto/aegis128-core.c:28).
const MIN_AUTH_SIZE: usize = 8;
/// AEGIS128_MAX_AUTH_SIZE (crypto/aegis128-core.c:29).
const MAX_AUTH_SIZE: usize = 16;
/// AEGIS_BLOCK_SIZE (crypto/aegis.h:16).
const BLOCK_SIZE: usize = 16;
/// AEGIS_BLOCK_ALIGN (crypto/aegis.h:28): alignof(union aegis_block),
/// which carries two __le64 words.
const BLOCK_ALIGN: usize = 8;

/// union aegis_block (crypto/aegis.h:18-22), kept as its byte view.
#[derive(Clone, Copy)]
struct AegisBlock([u8; BLOCK_SIZE]);

impl AegisBlock {
    /// words32[i] as a little-endian u32.
    fn word32(&self, i: usize) -> u32 {
        u32::from_le_bytes([
            self.0[4 * i],
            self.0[4 * i + 1],
            self.0[4 * i + 2],
            self.0[4 * i + 3],
        ])
    }

    fn set_word32(&mut self, i: usize, w: u32) {
        self.0[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }

    /// crypto_aegis_block_xor (crypto/aegis.h:46-52).
    fn xor(&mut self, other: &Self) {
        for (a, b) in self.0.iter_mut().zip(other.0.iter()) {
            *a ^= *b;
        }
    }

    /// crypto_aegis_block_and (crypto/aegis.h:54-58).
    fn and(&mut self, other: &Self) {
        for (a, b) in self.0.iter_mut().zip(other.0.iter()) {
            *a &= *b;
        }
    }
}

/// crypto_aegis_const[0] (crypto/aegis128-core.c:40-43), the little-endian
/// bytes of the two words64.
const CONST0: AegisBlock = AegisBlock([
    0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62,
]);

/// crypto_aegis_const[1] (crypto/aegis128-core.c:44-47).
const CONST1: AegisBlock = AegisBlock([
    0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd,
]);

/// struct aegis_state (crypto/aegis128-core.c:31-33).
struct AegisState {
    blocks: [AegisBlock; STATE_BLOCKS],
}

/// struct aegis_ctx (crypto/aegis128-core.c:35-37). This handwritten
/// #[repr(C)] mirror exists because the C type is defined in the .c
/// file and appears in no header, so bindgen can never see it; the
/// layout is only the 16-byte key, matching cra_ctxsize below.
#[repr(C)]
struct AegisCtx {
    key: AegisBlock,
}

/// crypto_aegis_aesenc (crypto/aegis.h:60-77): one AES round over the
/// shared S-box table. Every C call site passes the destination as the
/// key too, so the key value is captured before the destination is
/// overwritten.
fn aesenc(dst: &mut AegisBlock, src: &AegisBlock) {
    // SAFETY: aes_enc_tab is the extern static S-box table
    // (include/crypto/aes.h:424, lib/crypto/aes.c:146), read-only here.
    let t = unsafe { &*core::ptr::addr_of!(bindings::aes_enc_tab) };
    let s = &src.0;
    let key = *dst;
    let d0 = t[s[0] as usize]
        ^ t[s[5] as usize].rotate_left(8)
        ^ t[s[10] as usize].rotate_left(16)
        ^ t[s[15] as usize].rotate_left(24);
    let d1 = t[s[4] as usize]
        ^ t[s[9] as usize].rotate_left(8)
        ^ t[s[14] as usize].rotate_left(16)
        ^ t[s[3] as usize].rotate_left(24);
    let d2 = t[s[8] as usize]
        ^ t[s[13] as usize].rotate_left(8)
        ^ t[s[2] as usize].rotate_left(16)
        ^ t[s[7] as usize].rotate_left(24);
    let d3 = t[s[12] as usize]
        ^ t[s[1] as usize].rotate_left(8)
        ^ t[s[6] as usize].rotate_left(16)
        ^ t[s[11] as usize].rotate_left(24);
    dst.set_word32(0, d0 ^ key.word32(0));
    dst.set_word32(1, d1 ^ key.word32(1));
    dst.set_word32(2, d2 ^ key.word32(2));
    dst.set_word32(3, d3 ^ key.word32(3));
}

/// crypto_aegis128_update (crypto/aegis128-core.c:61-70).
fn update(state: &mut AegisState) {
    let tmp = state.blocks[STATE_BLOCKS - 1];
    for i in (1..STATE_BLOCKS).rev() {
        // The destination is also the key, like every C call site.
        let src = state.blocks[i - 1];
        let cur = &mut state.blocks[i];
        aesenc(cur, &src);
    }
    let cur = &mut state.blocks[0];
    aesenc(cur, &tmp);
}

/// crypto_aegis128_update_a (crypto/aegis128-core.c:73-84), generic path.
fn update_a(state: &mut AegisState, msg: &AegisBlock) {
    update(state);
    state.blocks[0].xor(msg);
}

/// crypto_aegis128_update_u (crypto/aegis128-core.c:86-97), generic path.
///
/// # Safety
///
/// msg must point to BLOCK_SIZE readable bytes.
unsafe fn update_u(state: &mut AegisState, msg: *const u8) {
    update(state);
    let b = &mut state.blocks[0].0;
    let dst = b.as_mut_ptr();
    let src1 = b.as_ptr();
    // SAFETY: msg holds BLOCK_SIZE readable bytes per the caller; dst may
    // alias src1, the crypto_xor contract. This is the Rust half of
    // __crypto_xor that the C inline crypto_xor reaches.
    unsafe {
        kernel::crypto_utils::__crypto_xor_rs(dst, src1, msg, BLOCK_SIZE as c_uint);
    }
}

/// crypto_aegis128_init (crypto/aegis128-core.c:98-121).
///
/// # Safety
///
/// iv must point to NONCE_SIZE readable bytes.
unsafe fn init(state: &mut AegisState, key: &AegisBlock, iv: *const u8) {
    let mut key_iv = *key;
    let kdst = key_iv.0.as_mut_ptr();
    let ksrc = key_iv.0.as_ptr();
    // SAFETY: iv holds NONCE_SIZE readable bytes per the request
    // contract; key_iv aliases itself as source, the crypto_xor
    // contract.
    unsafe {
        kernel::crypto_utils::__crypto_xor_rs(kdst, ksrc, iv, BLOCK_SIZE as c_uint);
    }

    state.blocks[0] = key_iv;
    state.blocks[1] = CONST1;
    state.blocks[2] = CONST0;
    state.blocks[3] = *key;
    state.blocks[4] = *key;

    state.blocks[3].xor(&CONST0);
    state.blocks[4].xor(&CONST1);

    for _ in 0..5 {
        update_a(state, key);
        update_a(state, &key_iv);
    }
}

/// crypto_aegis128_ad (crypto/aegis128-core.c:123-146), generic path.
///
/// # Safety
///
/// src must point to size readable bytes.
unsafe fn ad(state: &mut AegisState, mut src: *const u8, mut size: c_uint) {
    if (src as usize) % BLOCK_ALIGN == 0 {
        while size >= BLOCK_SIZE as c_uint {
            // SAFETY: src is aligned and holds a full block; update_a
            // only reads it.
            update_a(state, unsafe { &*src.cast::<AegisBlock>() });
            size -= BLOCK_SIZE as c_uint;
            // SAFETY: a whole block was consumed.
            src = unsafe { src.add(BLOCK_SIZE) };
        }
    } else {
        while size >= BLOCK_SIZE as c_uint {
            // SAFETY: src holds a full block of readable bytes.
            unsafe { update_u(state, src) };
            size -= BLOCK_SIZE as c_uint;
            src = unsafe { src.add(BLOCK_SIZE) };
        }
    }
}

/// crypto_aegis128_process_ad (crypto/aegis128-core.c:276-317), generic
/// path.
///
/// # Safety
///
/// sg_src must be the request source scatterlist with assoclen bytes of
/// associated data.
unsafe fn process_ad(
    state: &mut AegisState,
    sg_src: *mut bindings::scatterlist,
    mut assoclen: c_uint,
) {
    let mut walk = bindings::scatter_walk::default();
    let mut buf = AegisBlock([0; BLOCK_SIZE]);
    let mut pos: c_uint = 0;

    // SAFETY: scatterwalk_start initializes walk from the head of the
    // source scatterlist.
    unsafe { bindings::scatterwalk_start(&mut walk, sg_src) };
    while assoclen != 0 {
        // SAFETY: walk is live; assoclen is the remaining associated
        // data length.
        let size = unsafe { bindings::scatterwalk_next(&mut walk, assoclen) };
        // SAFETY: the segment was mapped; walk.addr points at its first
        // byte.
        let mut src = unsafe { bindings::scatterwalk_addr(&mut walk).cast::<u8>() };
        let mut left = size;

        if pos + size >= BLOCK_SIZE as c_uint {
            if pos > 0 {
                let fill = BLOCK_SIZE as c_uint - pos;
                // SAFETY: src holds size readable bytes; buf has a
                // fill-sized free tail after pos.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        src,
                        buf.0.as_mut_ptr().add(pos as usize),
                        fill as usize,
                    );
                }
                update_a(state, &buf);
                pos = 0;
                left -= fill;
                // SAFETY: fill bytes were consumed.
                src = unsafe { src.add(fill as usize) };
            }

            // SAFETY: src holds left readable bytes.
            unsafe { ad(state, src, left) };
            // SAFETY: move past the whole blocks ad() consumed.
            src = unsafe { src.add((left & !(BLOCK_SIZE as c_uint - 1)) as usize) };
            left &= BLOCK_SIZE as c_uint - 1;
        }

        // SAFETY: src holds left readable bytes; buf has left free bytes
        // after pos.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src,
                buf.0.as_mut_ptr().add(pos as usize),
                left as usize,
            );
        }

        pos += left;
        assoclen -= size;
        // SAFETY: size bytes of the segment were consumed.
        unsafe { bindings::scatterwalk_done_src(&mut walk, size) };
    }

    if pos > 0 {
        for b in &mut buf.0[pos as usize..] {
            *b = 0;
        }
        update_a(state, &buf);
    }
}

/// crypto_aegis128_wipe_chunk (crypto/aegis128-core.c:147-151).
///
/// # Safety
///
/// dst must hold size writable bytes; the state is unused (C passes
/// NULL).
unsafe fn wipe_chunk(_state: *mut AegisState, dst: *mut u8, _src: *const u8, size: c_uint) {
    // SAFETY: dst holds size writable bytes per the walk contract.
    unsafe { bindings::memzero_explicit(dst.cast(), size as usize) };
}

/// crypto_aegis128_encrypt_chunk (crypto/aegis128-core.c:153-211),
/// generic path.
///
/// # Safety
///
/// state must be live; dst must hold size writable bytes; src must hold
/// size readable bytes.
unsafe fn encrypt_chunk(
    state: *mut AegisState,
    mut dst: *mut u8,
    mut src: *const u8,
    mut size: c_uint,
) {
    // SAFETY: the walk contract guarantees a live state and mapped src
    // and dst buffers.
    let state = unsafe { &mut *state };

    if (src as usize) % BLOCK_ALIGN == 0 && (dst as usize) % BLOCK_ALIGN == 0 {
        while size >= BLOCK_SIZE as c_uint {
            // SAFETY: src is aligned and holds a full block.
            let src_blk = unsafe { &*src.cast::<AegisBlock>() };
            let mut tmp = state.blocks[2];
            tmp.and(&state.blocks[3]);
            tmp.xor(&state.blocks[4]);
            tmp.xor(&state.blocks[1]);
            tmp.xor(src_blk);

            update_a(state, src_blk);

            // SAFETY: dst is aligned and holds a full block.
            unsafe { *(dst.cast::<AegisBlock>()) = tmp };

            size -= BLOCK_SIZE as c_uint;
            // SAFETY: a whole block was consumed.
            src = unsafe { src.add(BLOCK_SIZE) };
            dst = unsafe { dst.add(BLOCK_SIZE) };
        }
    } else {
        while size >= BLOCK_SIZE as c_uint {
            let mut tmp = state.blocks[2];
            tmp.and(&state.blocks[3]);
            tmp.xor(&state.blocks[4]);
            tmp.xor(&state.blocks[1]);
            let tdst = tmp.0.as_mut_ptr();
            let tsrc = tmp.0.as_ptr();
            // SAFETY: src holds a full block of readable bytes; tmp
            // aliases itself as source, the crypto_xor contract.
            unsafe {
                kernel::crypto_utils::__crypto_xor_rs(tdst, tsrc, src, BLOCK_SIZE as c_uint);
            }
            // SAFETY: src holds a full block of readable bytes.
            unsafe { update_u(state, src) };

            // SAFETY: dst holds a full block of writable bytes.
            unsafe { core::ptr::copy_nonoverlapping(tmp.0.as_ptr(), dst, BLOCK_SIZE) };

            size -= BLOCK_SIZE as c_uint;
            src = unsafe { src.add(BLOCK_SIZE) };
            dst = unsafe { dst.add(BLOCK_SIZE) };
        }
    }

    if size > 0 {
        let mut msg = AegisBlock([0; BLOCK_SIZE]);
        // SAFETY: src holds size readable bytes.
        unsafe { core::ptr::copy_nonoverlapping(src, msg.0.as_mut_ptr(), size as usize) };

        let mut tmp = state.blocks[2];
        tmp.and(&state.blocks[3]);
        tmp.xor(&state.blocks[4]);
        tmp.xor(&state.blocks[1]);

        update_a(state, &msg);

        msg.xor(&tmp);
        // SAFETY: dst holds size writable bytes.
        unsafe { core::ptr::copy_nonoverlapping(msg.0.as_ptr(), dst, size as usize) };
    }
}

/// crypto_aegis128_decrypt_chunk (crypto/aegis128-core.c:214-273),
/// generic path.
///
/// # Safety
///
/// state must be live; dst must hold size writable bytes; src must hold
/// size readable bytes.
unsafe fn decrypt_chunk(
    state: *mut AegisState,
    mut dst: *mut u8,
    mut src: *const u8,
    mut size: c_uint,
) {
    // SAFETY: the walk contract guarantees a live state and mapped src
    // and dst buffers.
    let state = unsafe { &mut *state };

    if (src as usize) % BLOCK_ALIGN == 0 && (dst as usize) % BLOCK_ALIGN == 0 {
        while size >= BLOCK_SIZE as c_uint {
            // SAFETY: src is aligned and holds a full block.
            let src_blk = unsafe { &*src.cast::<AegisBlock>() };
            let mut tmp = state.blocks[2];
            tmp.and(&state.blocks[3]);
            tmp.xor(&state.blocks[4]);
            tmp.xor(&state.blocks[1]);
            tmp.xor(src_blk);

            update_a(state, &tmp);

            // SAFETY: dst is aligned and holds a full block.
            unsafe { *(dst.cast::<AegisBlock>()) = tmp };

            size -= BLOCK_SIZE as c_uint;
            src = unsafe { src.add(BLOCK_SIZE) };
            dst = unsafe { dst.add(BLOCK_SIZE) };
        }
    } else {
        while size >= BLOCK_SIZE as c_uint {
            let mut tmp = state.blocks[2];
            tmp.and(&state.blocks[3]);
            tmp.xor(&state.blocks[4]);
            tmp.xor(&state.blocks[1]);
            let tdst = tmp.0.as_mut_ptr();
            let tsrc = tmp.0.as_ptr();
            // SAFETY: src holds a full block of readable bytes; tmp
            // aliases itself as source, the crypto_xor contract.
            unsafe {
                kernel::crypto_utils::__crypto_xor_rs(tdst, tsrc, src, BLOCK_SIZE as c_uint);
            }

            update_a(state, &tmp);

            // SAFETY: dst holds a full block of writable bytes.
            unsafe { core::ptr::copy_nonoverlapping(tmp.0.as_ptr(), dst, BLOCK_SIZE) };

            size -= BLOCK_SIZE as c_uint;
            src = unsafe { src.add(BLOCK_SIZE) };
            dst = unsafe { dst.add(BLOCK_SIZE) };
        }
    }

    if size > 0 {
        let mut msg = AegisBlock([0; BLOCK_SIZE]);
        // SAFETY: src holds size readable bytes.
        unsafe { core::ptr::copy_nonoverlapping(src, msg.0.as_mut_ptr(), size as usize) };

        let mut tmp = state.blocks[2];
        tmp.and(&state.blocks[3]);
        tmp.xor(&state.blocks[4]);
        tmp.xor(&state.blocks[1]);
        msg.xor(&tmp);
        // The C memset(msg.bytes + size, 0, AEGIS_BLOCK_SIZE - size)
        // runs AFTER the full-block xor: msg.xor(&tmp) wrote tmp's tail
        // bytes, so the tail must be cleared again before update_a or
        // the authentication state diverges from C.
        for b in &mut msg.0[size as usize..] {
            *b = 0;
        }

        update_a(state, &msg);

        // SAFETY: dst holds size writable bytes.
        unsafe { core::ptr::copy_nonoverlapping(msg.0.as_ptr(), dst, size as usize) };
    }
}

/// One chunk processing callback, the C crypt function pointer of
/// crypto_aegis128_process_crypt (crypto/aegis128-core.c:320-323). The
/// wipe callback ignores the state (C passes NULL there).
type ChunkFn = unsafe fn(state: *mut AegisState, dst: *mut u8, src: *const u8, size: c_uint);

/// crypto_aegis128_process_crypt (crypto/aegis128-core.c:320-339).
///
/// # Safety
///
/// walk must be live and initialized; state may be NULL only for the
/// wipe callback.
unsafe fn process_crypt(
    state: *mut AegisState,
    walk: *mut bindings::skcipher_walk,
    crypt: ChunkFn,
) -> c_int {
    let mut err = 0;
    // SAFETY: walk is initialized by the aead walk call and stays live
    // for the duration of the request.
    while unsafe { (*walk).nbytes } != 0 {
        let mut nbytes = unsafe { (*walk).nbytes };
        if nbytes < unsafe { (*walk).total } {
            // round_down(nbytes, walk->stride); stride is the aead
            // chunksize, 16.
            nbytes -= nbytes % unsafe { (*walk).stride };
        }
        // SAFETY: the walk contract (include/crypto/internal/skcipher.h)
        // hands nbytes writable bytes at dst and nbytes readable bytes at
        // src for the current chunk.
        unsafe {
            crypt(
                state,
                (*walk).__bindgen_anon_2.dst.virt.addr.cast::<u8>(),
                (*walk).__bindgen_anon_1.src.virt.addr.cast::<u8>(),
                nbytes,
            );
        }
        // SAFETY: walk is live; res is the chunk remainder.
        err = unsafe { bindings::skcipher_walk_done(walk, ((*walk).nbytes - nbytes) as c_int) };
    }
    err
}

/// crypto_aegis128_final (crypto/aegis128-core.c:342-361).
fn aegis_final(state: &mut AegisState, tag_xor: &mut AegisBlock, assoclen: u64, cryptlen: u64) {
    let assocbits = assoclen.wrapping_mul(8);
    let cryptbits = cryptlen.wrapping_mul(8);

    let mut tmp = AegisBlock([0; BLOCK_SIZE]);
    tmp.set_word32(0, assocbits as u32);
    tmp.set_word32(1, (assocbits >> 32) as u32);
    tmp.set_word32(2, cryptbits as u32);
    tmp.set_word32(3, (cryptbits >> 32) as u32);

    tmp.xor(&state.blocks[3]);

    for _ in 0..7 {
        update_a(state, &tmp);
    }

    for i in 0..STATE_BLOCKS {
        tag_xor.xor(&state.blocks[i]);
    }
}

/// crypto_aegis128_setkey (crypto/aegis128-core.c:364-374): reject a key
/// that is not AEGIS128_KEY_SIZE bytes, then store it in the per-tfm
/// context. The length check is what keeps a direct call with a short
/// key from reading out of bounds; there is no panic path in the
/// callback.
unsafe extern "C" fn aegis128_setkey(
    tfm: *mut bindings::crypto_aead,
    key: *const u8,
    keylen: c_uint,
) -> c_int {
    if keylen as usize != KEY_SIZE {
        return EINVAL.to_errno();
    }
    // SAFETY: tfm owns an AegisCtx (cra_ctxsize below); the core
    // serializes setkey against use of the tfm.
    let ctx = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<AegisCtx>();
    // SAFETY: key holds KEY_SIZE readable bytes per the check above.
    unsafe {
        core::ptr::copy_nonoverlapping(key, (*ctx).key.0.as_mut_ptr(), KEY_SIZE);
    }
    0
}

/// crypto_aegis128_setauthsize (crypto/aegis128-core.c:376-384): only tag
/// sizes between AEGIS128_MIN_AUTH_SIZE and AEGIS128_MAX_AUTH_SIZE are
/// supported.
unsafe extern "C" fn aegis128_setauthsize(
    _tfm: *mut bindings::crypto_aead,
    authsize: c_uint,
) -> c_int {
    if authsize > MAX_AUTH_SIZE as c_uint {
        return EINVAL.to_errno();
    }
    if authsize < MIN_AUTH_SIZE as c_uint {
        return EINVAL.to_errno();
    }
    0
}

/// crypto_aegis128_encrypt_generic (crypto/aegis128-core.c:386-406).
unsafe extern "C" fn aegis128_encrypt(req: *mut bindings::aead_request) -> c_int {
    // SAFETY: req is a live request; the tfm owns an AegisCtx.
    let tfm = unsafe { bindings::crypto_aead_reqtfm(req) };
    let authsize = unsafe { bindings::crypto_aead_authsize(tfm) };
    let ctx = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<AegisCtx>();
    let cryptlen = unsafe { (*req).cryptlen };
    let assoclen = unsafe { (*req).assoclen };
    let iv = unsafe { (*req).iv };
    let src = unsafe { (*req).src };
    let dst = unsafe { (*req).dst };

    let mut walk = bindings::skcipher_walk::default();
    let mut state = AegisState {
        blocks: [AegisBlock([0; BLOCK_SIZE]); STATE_BLOCKS],
    };

    // SAFETY: walk is owned by this call and only passed to the core;
    // req is the live request; atomic=false lets the core sleep for
    // bounce buffers, exactly like C.
    unsafe { bindings::skcipher_walk_aead_encrypt(&mut walk, req, false) };
    // SAFETY: ctx holds the key set by setkey; iv holds NONCE_SIZE
    // readable bytes.
    unsafe { init(&mut state, &(*ctx).key, iv) };
    // SAFETY: src is the request source scatterlist with assoclen bytes
    // of associated data.
    unsafe { process_ad(&mut state, src, assoclen) };
    // SAFETY: state and walk are live.
    unsafe { process_crypt(&mut state, &mut walk, encrypt_chunk) };

    let mut tag = AegisBlock([0; BLOCK_SIZE]);
    aegis_final(&mut state, &mut tag, assoclen as u64, cryptlen as u64);
    // SAFETY: dst maps assoclen + cryptlen + authsize bytes total; the
    // tag goes at assoclen + cryptlen (out = 1).
    unsafe {
        bindings::scatterwalk_map_and_copy(
            tag.0.as_mut_ptr().cast(),
            dst,
            assoclen + cryptlen,
            authsize,
            1,
        )
    };
    0
}

/// crypto_aegis128_decrypt_generic (crypto/aegis128-core.c:408-437).
unsafe extern "C" fn aegis128_decrypt(req: *mut bindings::aead_request) -> c_int {
    // SAFETY: req is a live request; the tfm owns an AegisCtx.
    let tfm = unsafe { bindings::crypto_aead_reqtfm(req) };
    let authsize = unsafe { bindings::crypto_aead_authsize(tfm) };
    let ctx = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<AegisCtx>();
    let assoclen = unsafe { (*req).assoclen };
    let cryptlen = unsafe { (*req).cryptlen - authsize };
    let iv = unsafe { (*req).iv };
    let src = unsafe { (*req).src };

    let mut walk = bindings::skcipher_walk::default();
    let mut state = AegisState {
        blocks: [AegisBlock([0; BLOCK_SIZE]); STATE_BLOCKS],
    };
    let mut tag = AegisBlock([0; BLOCK_SIZE]);

    // SAFETY: src maps assoclen + cryptlen + authsize bytes total; the
    // received tag sits at assoclen + cryptlen (out = 0).
    unsafe {
        bindings::scatterwalk_map_and_copy(
            tag.0.as_mut_ptr().cast(),
            src,
            assoclen + cryptlen,
            authsize,
            0,
        )
    };

    // SAFETY: walk is owned by this call and only passed to the core;
    // req is the live request.
    unsafe { bindings::skcipher_walk_aead_decrypt(&mut walk, req, false) };
    // SAFETY: ctx holds the key set by setkey; iv holds NONCE_SIZE
    // readable bytes.
    unsafe { init(&mut state, &(*ctx).key, iv) };
    // SAFETY: src is the request source scatterlist with assoclen bytes
    // of associated data.
    unsafe { process_ad(&mut state, src, assoclen) };
    // SAFETY: state and walk are live.
    unsafe { process_crypt(&mut state, &mut walk, decrypt_chunk) };
    // aegis_final() XORs the computed tag into the received tag; all zero then
    // means authentic.
    aegis_final(&mut state, &mut tag, assoclen as u64, cryptlen as u64);

    // crypto_memneq(tag.bytes, zeros, authsize): an OR reduction with no
    // source-level early exit, the same source shape as the C generic
    // comparison. Machine-code constant time is not proven here (C uses
    // OPTIMIZER_HIDE_VAR around each accumulation; Rust has no
    // equivalent barrier).
    let mut neq: u8 = 0;
    for i in 0..authsize as usize {
        neq |= tag.0[i];
    }
    if neq != 0 {
        // From Chapter 4 'Security Analysis' of the AEGIS spec: if
        // verification fails, the decrypted plaintext and the wrong
        // authentication tag must not be given as output. Re-walk the
        // request and wipe the destination, exactly like C.
        unsafe { bindings::skcipher_walk_aead_decrypt(&mut walk, req, false) };
        unsafe { process_crypt(core::ptr::null_mut(), &mut walk, wipe_chunk) };
        // SAFETY: tag is a local secret buffer.
        unsafe { bindings::memzero_explicit(tag.0.as_mut_ptr().cast(), tag.0.len()) };
        return EBADMSG.to_errno();
    }
    0
}

struct Aegis128(KBox<bindings::aead_alg>);

// SAFETY: the boxed alg has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters
// it.
unsafe impl Send for Aegis128 {}
// SAFETY: after registration only the crypto core mutates the alg; drop
// is the sole unregister path.
unsafe impl Sync for Aegis128 {}

impl kernel::Module for Aegis128 {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid aead_alg; every field the crypto
        // core reads is set below.
        let mut alg = unsafe { core::mem::zeroed::<bindings::aead_alg>() };
        alg.setkey = Some(aegis128_setkey);
        alg.setauthsize = Some(aegis128_setauthsize);
        alg.encrypt = Some(aegis128_encrypt);
        alg.decrypt = Some(aegis128_decrypt);
        alg.ivsize = NONCE_SIZE as c_uint;
        alg.maxauthsize = MAX_AUTH_SIZE as c_uint;
        alg.chunksize = BLOCK_SIZE as c_uint;
        alg.base.cra_blocksize = 1;
        alg.base.cra_ctxsize = core::mem::size_of::<AegisCtx>() as c_uint;
        alg.base.cra_priority = 100;
        // SAFETY: strscpy into the CRYPTO_MAX_ALG_NAME-sized arrays; both
        // literals fit.
        unsafe {
            bindings::shash_set_name(&mut alg.base, c"aegis128".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(
                &mut alg.base,
                c"aegis128-generic".to_bytes_with_nul().as_ptr(),
            );
        }
        let mut alg = KBox::new(alg, GFP_KERNEL)?;
        // module.as_ptr() is NULL when builtin (macros/module.rs); the
        // crypto core tolerates a NULL owner and a builtin module cannot
        // unload.
        alg.base.cra_module = module.as_ptr();
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address.
        match unsafe { bindings::crypto_register_aead(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for Aegis128 {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_aead(&mut *self.0) };
    }
}
