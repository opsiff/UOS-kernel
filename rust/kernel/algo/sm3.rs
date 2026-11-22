// SPDX-License-Identifier: GPL-2.0

//! SM3, mirror of lib/crypto/sm3.c.
//!
//! Counterparts of sm3_init(), sm3_update(), sm3_final() and the one-shot
//! sm3().  lib/crypto/sm3.c keeps the C ABI and forwards to the extern "C"
//! facade in kernel::sm3 when CONFIG_RUST is enabled; with CONFIG_RUST=n
//! the original C implementation is used instead, so a kernel without Rust
//! support still links.
//!
//! # State layout contract
//!
//! The context is struct sm3_ctx from include/crypto/sm3.h (available as
//! bindings), allocated and embedded by C callers (the shash desc ctx, the
//! iscsi CHAP authentication in
//! drivers/target/iscsi/iscsi_target_auth.c and the KUnit tests).  Rust
//! never allocates it on the C side; it only reads and writes the C caller
//! memory through the raw pointer, so the two sides cannot disagree on
//! layout.  The message is loaded big-endian and the digest is written
//! big-endian, the same byte order the C get_unaligned_be32() /
//! put_unaligned_be32() round trips preserve.
//!
//! # Architecture acceleration
//!
//! The x86_64 AVX/BMI2 sm3_blocks hook and the arm64 CE and riscv vector
//! hooks only exist in the C implementation; CONFIG_CRYPTO_LIB_SM3_ARCH is
//! gated off under CONFIG_RUST in lib/crypto/Kconfig, so RUST=y builds run
//! the generic round body from this module (the SHA-3 precedent).
//!
//! # Removal path
//!
//! The C file stays as the carrier of the EXPORT_SYMBOL_GPLs; Rust only
//! emits EXPORT_SYMBOL_RUST_GPL (rust/exports.c), so the exports cannot
//! move.  The C bodies can be reclaimed once the last C callers migrate.

use crate::bindings;

/// SM3_DIGEST_SIZE (include/crypto/sm3.h).
pub const SM3_DIGEST_SIZE: usize = 32;
/// SM3_BLOCK_SIZE (include/crypto/sm3.h).
pub const SM3_BLOCK_SIZE: usize = 64;

// sm3_iv (lib/crypto/sm3.c:24-29).
const SM3_IV: [u32; 8] = [
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
];

// K[64] (lib/crypto/sm3.c:31-56): the T constants pre-rotated per round, so
// round j uses K[j] as the t operand directly (GM/T 0004-2012 section 4.4).
const K: [u32; 64] = [
    0x79cc4519, 0xf3988a32, 0xe7311465, 0xce6228cb, 0x9cc45197, 0x3988a32f, 0x7311465e, 0xe6228cbc,
    0xcc451979, 0x988a32f3, 0x311465e7, 0x6228cbce, 0xc451979c, 0x88a32f39, 0x11465e73, 0x228cbce6,
    0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c, 0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
    0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec, 0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5,
    0x7a879d8a, 0xf50f3b14, 0xea1e7629, 0xd43cec53, 0xa879d8a7, 0x50f3b14f, 0xa1e7629e, 0x43cec53d,
    0x879d8a7a, 0x0f3b14f5, 0x1e7629ea, 0x3cec53d4, 0x79d8a7a8, 0xf3b14f50, 0xe7629ea1, 0xcec53d43,
    0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c, 0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
    0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec, 0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5,
];

// P0 (lib/crypto/sm3.c:78).
fn p0(x: u32) -> u32 {
    x ^ x.rotate_left(9) ^ x.rotate_left(17)
}

// P1 (lib/crypto/sm3.c:79).
fn p1(x: u32) -> u32 {
    x ^ x.rotate_left(15) ^ x.rotate_left(23)
}

// FF (lib/crypto/sm3.c:81-83): rounds 0-15 use the xor form, rounds 16-63
// the majority form, mirroring the FF1/FF2 macro selection.
fn ff(x: u32, y: u32, z: u32, round: usize) -> u32 {
    if round < 16 {
        x ^ y ^ z
    } else {
        (x & y) | (x & z) | (y & z)
    }
}

// GG (lib/crypto/sm3.c:85-87), same GG1/GG2 selection.
fn gg(x: u32, y: u32, z: u32, round: usize) -> u32 {
    if round < 16 {
        x ^ y ^ z
    } else {
        (x & y) | (!x & z)
    }
}

// sm3_block_generic (lib/crypto/sm3.c:104-181): one compression pass over a
// 64-byte block.  The C rotates the R() macro argument names between the 64
// invocations instead of moving the values; the loop mirrors that by
// rotating the variable bindings, and the message schedule W[16] is
// expanded in place like the C W1()/W2() macros.
fn sm3_block(state: &mut bindings::sm3_block_state, block: &[u8], w: &mut [u32; 16]) {
    let mut a = state.h[0];
    let mut b = state.h[1];
    let mut c = state.h[2];
    let mut d = state.h[3];
    let mut e = state.h[4];
    let mut f = state.h[5];
    let mut g = state.h[6];
    let mut h = state.h[7];

    // I(i) for i in 0-15 (lib/crypto/sm3.c:81): W[i] = get_unaligned_be32.
    for i in 0..16 {
        let o = 4 * i;
        w[i] = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
    }

    for j in 0..64 {
        let t = K[j];
        let w1 = w[j & 0x0f];
        // w2: I(j + 4) for the first 12 rounds (already loaded above),
        // W2(j + 4) afterwards (lib/crypto/sm3.c:83-85).
        let w2 = if j < 12 {
            w[j + 4]
        } else {
            let idx = (j + 4) & 0x0f;
            let v = p1(w[idx] ^ w[(j - 5) & 0x0f] ^ w[(j + 1) & 0x0f].rotate_left(15))
                ^ w[(j - 9) & 0x0f].rotate_left(7)
                ^ w[(j - 2) & 0x0f];
            w[idx] = v;
            v
        };

        let ss1 = a
            .rotate_left(12)
            .wrapping_add(e)
            .wrapping_add(t)
            .rotate_left(7);
        let ss2 = ss1 ^ a.rotate_left(12);

        d = d
            .wrapping_add(ff(a, b, c, j))
            .wrapping_add(ss2)
            .wrapping_add(w1 ^ w2);
        h = h
            .wrapping_add(gg(e, f, g, j))
            .wrapping_add(ss1)
            .wrapping_add(w1);
        b = b.rotate_left(9);
        f = f.rotate_left(19);
        h = p0(h);

        // The next round's roles are (d, a, b, c, h, e, f, g), matching the
        // rotated argument lists of the C R() calls.
        (a, b, c, d) = (d, a, b, c);
        (e, f, g, h) = (h, e, f, g);
    }

    state.h[0] ^= a;
    state.h[1] ^= b;
    state.h[2] ^= c;
    state.h[3] ^= d;
    state.h[4] ^= e;
    state.h[5] ^= f;
    state.h[6] ^= g;
    state.h[7] ^= h;
}

// sm3_blocks_generic (lib/crypto/sm3.c:183-193): process nblocks full
// blocks, then zeroize the message schedule (memzero_explicit).
fn sm3_blocks(state: &mut bindings::sm3_block_state, mut data: &[u8], mut nblocks: usize) {
    let mut w = [0u32; 16];

    while nblocks > 0 {
        sm3_block(state, &data[..SM3_BLOCK_SIZE], &mut w);
        data = &data[SM3_BLOCK_SIZE..];
        nblocks -= 1;
    }
    zeroize(&mut w);
}

/// sm3_init(), mirrors lib/crypto/sm3.c:204-208.
///
/// The context is written wholesale with the initial IV and a zero byte
/// count; the partial block buffer is left untouched, like the C.
pub fn sm3_init(ctx: &mut bindings::sm3_ctx) {
    ctx.state.h = SM3_IV;
    ctx.bytecount = 0;
}

/// sm3_update(), mirrors lib/crypto/sm3.c:210-237.
///
/// data may be empty; a zero length is answered without reading, matching
/// the C early paths.
pub fn sm3_update(ctx: &mut bindings::sm3_ctx, mut data: &[u8]) {
    let mut partial = (ctx.bytecount % SM3_BLOCK_SIZE as u64) as usize;

    ctx.bytecount = ctx.bytecount.wrapping_add(data.len() as u64);

    if partial + data.len() >= SM3_BLOCK_SIZE {
        if partial != 0 {
            // memcpy(&ctx->buf[partial], data, l); data += l (C :216-221).
            let l = SM3_BLOCK_SIZE - partial;
            ctx.buf[partial..SM3_BLOCK_SIZE].copy_from_slice(&data[..l]);
            data = &data[l..];
            sm3_blocks(&mut ctx.state, &ctx.buf, 1);
        }

        let nblocks = data.len() / SM3_BLOCK_SIZE;
        if nblocks > 0 {
            sm3_blocks(&mut ctx.state, data, nblocks);
            data = &data[nblocks * SM3_BLOCK_SIZE..];
        }
        partial = 0;
    }
    if !data.is_empty() {
        // memcpy(&ctx->buf[partial], data, len) (C :235-236).
        ctx.buf[partial..partial + data.len()].copy_from_slice(data);
    }
}

// __sm3_final (lib/crypto/sm3.c:239-256): the 0x80 pad byte, the zero fill,
// the big-endian bit count and the final block, then the big-endian digest.
fn sm3_final_body(ctx: &mut bindings::sm3_ctx, out: &mut [u8]) {
    let bitcount = ctx.bytecount << 3;
    let mut partial = (ctx.bytecount % SM3_BLOCK_SIZE as u64) as usize;

    // ctx->buf[partial++] = 0x80 (C :241).
    ctx.buf[partial] = 0x80;
    partial += 1;
    if partial > SM3_BLOCK_SIZE - 8 {
        // memset(&ctx->buf[partial], 0, SM3_BLOCK_SIZE - partial) and a
        // padding block (C :242-246).
        ctx.buf[partial..].fill(0);
        sm3_blocks(&mut ctx.state, &ctx.buf, 1);
        partial = 0;
    }
    // memset(&ctx->buf[partial], 0, SM3_BLOCK_SIZE - 8 - partial) and the
    // big-endian bit count (C :247-248).
    ctx.buf[partial..SM3_BLOCK_SIZE - 8].fill(0);
    ctx.buf[SM3_BLOCK_SIZE - 8..].copy_from_slice(&bitcount.to_be_bytes());
    sm3_blocks(&mut ctx.state, &ctx.buf, 1);

    // put_unaligned_be32(ctx->state.h[i / 4], out + i) (C :250-251).
    for i in 0..SM3_DIGEST_SIZE {
        out[i] = (ctx.state.h[i / 4] >> (8 * (3 - i % 4))) as u8;
    }
}

/// sm3_final(), mirrors lib/crypto/sm3.c:253-257.
///
/// out must hold at least SM3_DIGEST_SIZE bytes, of which exactly
/// SM3_DIGEST_SIZE are written.  The context is zeroized before returning,
/// like the C sm3_zeroize_ctx().
pub fn sm3_final(ctx: &mut bindings::sm3_ctx, out: &mut [u8]) {
    sm3_final_body(ctx, out);
    zeroize(ctx);
}

/// sm3(), mirrors lib/crypto/sm3.c:259-266.
///
/// out must hold at least SM3_DIGEST_SIZE bytes, of which exactly
/// SM3_DIGEST_SIZE are written.
pub fn sm3(data: &[u8], out: &mut [u8]) {
    let mut ctx = core::mem::MaybeUninit::<bindings::sm3_ctx>::zeroed();
    // SAFETY: a zeroed sm3_ctx is valid plain data; sm3_init writes every
    // field the update and final paths read.
    let ctx = unsafe { &mut *ctx.as_mut_ptr() };
    sm3_init(ctx);
    sm3_update(ctx, data);
    sm3_final(ctx, out);
}

// memzero_explicit() helper for the final path: volatile writes keep the
// zeroization observable, mirroring the C barrier semantics.
fn zeroize<T>(value: &mut T) {
    let bytes = unsafe {
        core::slice::from_raw_parts_mut((value as *mut T).cast::<u8>(), core::mem::size_of::<T>())
    };
    for b in bytes {
        // SAFETY: bytes covers the live value owned by the caller.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}
