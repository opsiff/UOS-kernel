// SPDX-License-Identifier: GPL-2.0

//! SHA-3 and SHAKE, mirror of lib/crypto/sha3.c.
//!
//! Counterparts of __sha3_update(), sha3_final(), shake_squeeze() and the
//! one-shot sha3_224() / sha3_256() / sha3_384() / sha3_512() plus
//! shake128() / shake256().  lib/crypto/sha3.c keeps the C ABI and forwards
//! to the extern "C" facade in kernel::sha3 when CONFIG_RUST is enabled;
//! with CONFIG_RUST=n the original C implementation is used instead, so a
//! kernel without Rust support still links.  The initialization functions
//! are static inline in include/crypto/sha3.h and stay there; this module
//! mirrors their semantics for the Rust shash module.
//!
//! # State layout contract
//!
//! The contexts are struct __sha3_ctx / sha3_ctx / shake_ctx from
//! include/crypto/sha3.h (available as bindings), allocated and embedded by
//! C callers (crypto/jitterentropy-kcapi.c, the shash desc ctx).  Rust
//! never allocates them on the C side; it only reads and writes the C
//! caller memory through the raw pointer, so the two sides cannot disagree
//! on layout.  The state words stay little-endian in memory, the same byte
//! order the C le64_to_cpu() / cpu_to_le64() round trips preserve, so the
//! permutation operates on the bytes view of the state union and absorbs
//! and squeezes byte-wise.
//!
//! # Constant time
//!
//! jent_hash_time (crypto/jitterentropy-kcapi.c) uses sha3_final() as its
//! SP800-90B timing baseline, so the Keccak-f[1600] permutation must stay
//! constant time: the round body is xors and rotations only, with no
//! data-dependent branch or table look-up, mirroring the C.
//!
//! # Removal path
//!
//! The C file stays as the carrier of the EXPORT_SYMBOL_GPLs; Rust only
//! emits EXPORT_SYMBOL_RUST_GPL (rust/exports.c), so the exports cannot
//! move.  The C bodies can be reclaimed once the last C callers migrate.

use crate::bindings;

/// SHA3_KECCAK_ROUNDS (lib/crypto/sha3.c).
const SHA3_KECCAK_ROUNDS: usize = 24;

/// SHA3_224_DIGEST_SIZE (include/crypto/sha3.h).
pub const SHA3_224_DIGEST_SIZE: usize = 28;
/// SHA3_224_BLOCK_SIZE (include/crypto/sha3.h).
pub const SHA3_224_BLOCK_SIZE: usize = 144;
/// SHA3_256_DIGEST_SIZE (include/crypto/sha3.h).
pub const SHA3_256_DIGEST_SIZE: usize = 32;
/// SHA3_256_BLOCK_SIZE (include/crypto/sha3.h).
pub const SHA3_256_BLOCK_SIZE: usize = 136;
/// SHA3_384_DIGEST_SIZE (include/crypto/sha3.h).
pub const SHA3_384_DIGEST_SIZE: usize = 48;
/// SHA3_384_BLOCK_SIZE (include/crypto/sha3.h).
pub const SHA3_384_BLOCK_SIZE: usize = 104;
/// SHA3_512_DIGEST_SIZE (include/crypto/sha3.h).
pub const SHA3_512_DIGEST_SIZE: usize = 64;
/// SHA3_512_BLOCK_SIZE (include/crypto/sha3.h).
pub const SHA3_512_BLOCK_SIZE: usize = 72;
/// SHAKE128_BLOCK_SIZE (include/crypto/sha3.h).
pub const SHAKE128_BLOCK_SIZE: usize = 168;
/// SHAKE256_BLOCK_SIZE (include/crypto/sha3.h).
pub const SHAKE256_BLOCK_SIZE: usize = 136;

// sha3_keccakf_rndc (lib/crypto/sha3.c:38-45).
const RNDC: [u64; SHA3_KECCAK_ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

// The words and bytes members of union sha3_state alias the same 200 bytes
// (include/crypto/sha3.h).  The C keeps the words little-endian and touches
// the bytes view for absorbing, squeezing and the padding bytes; these two
// helpers are the only union access points.
fn state_bytes(state: &bindings::sha3_state) -> &[u8] {
    // SAFETY: the bytes member of the anonymous union is the active view,
    // the same array the C absorbs into and squeezes from.  bindgen nests
    // anonymous unions in a __bindgen_anon_1 field, so the path goes
    // through it (the iosys_map precedent in drm/gem/shmem.rs).
    unsafe { &state.__bindgen_anon_1.bytes }
}

fn state_bytes_mut(state: &mut bindings::sha3_state) -> &mut [u8] {
    // SAFETY: the bytes member of the anonymous union is the active view,
    // the same array the C absorbs into and squeezes from.
    unsafe { &mut state.__bindgen_anon_1.bytes }
}

// sha3_keccakf_one_round_generic (lib/crypto/sha3.c:52-156).  The rotation
// amounts and lane indices come straight from the C Rho Pi step; every
// operation is a rotate or an xor, so the round is data independent, which
// keeps the permutation constant time.
fn keccakf_one_round(st: &mut [u64; 25], round: usize) {
    // Theta (C :55-62).
    let mut bc = [0u64; 5];
    bc[0] = st[0] ^ st[5] ^ st[10] ^ st[15] ^ st[20];
    bc[1] = st[1] ^ st[6] ^ st[11] ^ st[16] ^ st[21];
    bc[2] = st[2] ^ st[7] ^ st[12] ^ st[17] ^ st[22];
    bc[3] = st[3] ^ st[8] ^ st[13] ^ st[18] ^ st[23];
    bc[4] = st[4] ^ st[9] ^ st[14] ^ st[19] ^ st[24];

    let t = [
        bc[4] ^ bc[1].rotate_left(1),
        bc[0] ^ bc[2].rotate_left(1),
        bc[1] ^ bc[3].rotate_left(1),
        bc[2] ^ bc[4].rotate_left(1),
        bc[3] ^ bc[0].rotate_left(1),
    ];

    st[0] ^= t[0];

    // Rho Pi (C :65-88): the C writes the rotated lanes back in place, so
    // the only lane that must be saved is st[1] (tt in the C).
    let tt = st[1];
    st[1] = (st[6] ^ t[1]).rotate_left(44);
    st[6] = (st[9] ^ t[4]).rotate_left(20);
    st[9] = (st[22] ^ t[2]).rotate_left(61);
    st[22] = (st[14] ^ t[4]).rotate_left(39);
    st[14] = (st[20] ^ t[0]).rotate_left(18);
    st[20] = (st[2] ^ t[2]).rotate_left(62);
    st[2] = (st[12] ^ t[2]).rotate_left(43);
    st[12] = (st[13] ^ t[3]).rotate_left(25);
    st[13] = (st[19] ^ t[4]).rotate_left(8);
    st[19] = (st[23] ^ t[3]).rotate_left(56);
    st[23] = (st[15] ^ t[0]).rotate_left(41);
    st[15] = (st[4] ^ t[4]).rotate_left(27);
    st[4] = (st[24] ^ t[4]).rotate_left(14);
    st[24] = (st[21] ^ t[1]).rotate_left(2);
    st[21] = (st[8] ^ t[3]).rotate_left(55);
    st[8] = (st[16] ^ t[1]).rotate_left(45);
    st[16] = (st[5] ^ t[0]).rotate_left(36);
    st[5] = (st[3] ^ t[3]).rotate_left(28);
    st[3] = (st[18] ^ t[3]).rotate_left(21);
    st[18] = (st[17] ^ t[2]).rotate_left(15);
    st[17] = (st[11] ^ t[1]).rotate_left(10);
    st[11] = (st[7] ^ t[2]).rotate_left(6);
    st[7] = (st[10] ^ t[0]).rotate_left(3);
    st[10] = (tt ^ t[1]).rotate_left(1);

    // Chi (C :90-152): each row computes ~x & y into bc first, then folds,
    // so the folds never see partially updated lanes.
    bc[0] = !st[1] & st[2];
    bc[1] = !st[2] & st[3];
    bc[2] = !st[3] & st[4];
    bc[3] = !st[4] & st[0];
    bc[4] = !st[0] & st[1];
    st[0] ^= bc[0];
    st[1] ^= bc[1];
    st[2] ^= bc[2];
    st[3] ^= bc[3];
    st[4] ^= bc[4];

    bc[0] = !st[6] & st[7];
    bc[1] = !st[7] & st[8];
    bc[2] = !st[8] & st[9];
    bc[3] = !st[9] & st[5];
    bc[4] = !st[5] & st[6];
    st[5] ^= bc[0];
    st[6] ^= bc[1];
    st[7] ^= bc[2];
    st[8] ^= bc[3];
    st[9] ^= bc[4];

    bc[0] = !st[11] & st[12];
    bc[1] = !st[12] & st[13];
    bc[2] = !st[13] & st[14];
    bc[3] = !st[14] & st[10];
    bc[4] = !st[10] & st[11];
    st[10] ^= bc[0];
    st[11] ^= bc[1];
    st[12] ^= bc[2];
    st[13] ^= bc[3];
    st[14] ^= bc[4];

    bc[0] = !st[16] & st[17];
    bc[1] = !st[17] & st[18];
    bc[2] = !st[18] & st[19];
    bc[3] = !st[19] & st[15];
    bc[4] = !st[15] & st[16];
    st[15] ^= bc[0];
    st[16] ^= bc[1];
    st[17] ^= bc[2];
    st[18] ^= bc[3];
    st[19] ^= bc[4];

    bc[0] = !st[21] & st[22];
    bc[1] = !st[22] & st[23];
    bc[2] = !st[23] & st[24];
    bc[3] = !st[24] & st[20];
    bc[4] = !st[20] & st[21];
    st[20] ^= bc[0];
    st[21] ^= bc[1];
    st[22] ^= bc[2];
    st[23] ^= bc[3];
    st[24] ^= bc[4];

    // Iota (C :155).
    st[0] ^= RNDC[round];
}

// sha3_keccakf_generic (lib/crypto/sha3.c:159-172): le64_to_cpu each state
// word, 24 rounds, cpu_to_le64 back.  On little-endian machines both
// conversions are no-ops, like the C.
fn keccakf(state: &mut bindings::sha3_state) {
    let mut st = [0u64; 25];
    {
        let bytes = state_bytes(state);
        for (i, w) in st.iter_mut().enumerate() {
            let o = 8 * i;
            *w = u64::from_le_bytes([
                bytes[o],
                bytes[o + 1],
                bytes[o + 2],
                bytes[o + 3],
                bytes[o + 4],
                bytes[o + 5],
                bytes[o + 6],
                bytes[o + 7],
            ]);
        }
    }
    for round in 0..SHA3_KECCAK_ROUNDS {
        keccakf_one_round(&mut st, round);
    }
    let bytes = state_bytes_mut(state);
    for (i, w) in st.iter().enumerate() {
        bytes[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
}

// sha3_absorb_blocks_generic (lib/crypto/sha3.c:175-190): XOR each full
// block into the state bytes and run Keccak-f.  The C XORs whole __le64
// words through get_unaligned(); XORing the bytes has the same effect for
// every endianness.
fn absorb_blocks(
    state: &mut bindings::sha3_state,
    data: &[u8],
    mut nblocks: usize,
    block_size: usize,
) {
    let mut offset = 0;
    while nblocks > 0 {
        let bytes = state_bytes_mut(state);
        for i in 0..block_size {
            bytes[i] ^= data[offset + i];
        }
        keccakf(state);
        offset += block_size;
        nblocks -= 1;
    }
}

/// __sha3_update(), mirrors lib/crypto/sha3.c:200-230.
///
/// data may be empty; a zero length is answered without reading, matching
/// the C early paths.
pub fn sha3_update(ctx: &mut bindings::__sha3_ctx, mut data: &[u8]) {
    let block_size = ctx.block_size as usize;
    let mut absorb_offset = ctx.absorb_offset as usize;

    // Warn if squeezing has already begun (C :206-207).  WARN_ON_ONCE in
    // the C emits a full WARN header with a stack trace; pr_warn_once is
    // the closest Rust surface and fires once per callsite like the C.
    if absorb_offset >= block_size {
        crate::pr_warn_once!("sha3: update after squeezing has begun\n");
    }

    if absorb_offset != 0 && absorb_offset + data.len() >= block_size {
        // crypto_xor(&ctx->state.bytes[absorb_offset], in,
        //            block_size - absorb_offset) (C :209-213).
        let n = block_size - absorb_offset;
        let bytes = state_bytes_mut(&mut ctx.state);
        for i in 0..n {
            bytes[absorb_offset + i] ^= data[i];
        }
        data = &data[n..];
        keccakf(&mut ctx.state);
        absorb_offset = 0;
    }

    if data.len() >= block_size {
        let nblocks = data.len() / block_size;
        absorb_blocks(&mut ctx.state, data, nblocks, block_size);
        data = &data[nblocks * block_size..];
    }

    if !data.is_empty() {
        // crypto_xor(&ctx->state.bytes[absorb_offset], in, in_len) (C :223).
        let bytes = state_bytes_mut(&mut ctx.state);
        for i in 0..data.len() {
            bytes[absorb_offset + i] ^= data[i];
        }
        absorb_offset += data.len();
    }
    ctx.absorb_offset = absorb_offset as u8;
}

/// sha3_final(), mirrors lib/crypto/sha3.c:233-243.
///
/// out must hold at least ctx->digest_size bytes, of which exactly
/// ctx->digest_size are written.  The context is zeroized before returning,
/// like the C sha3_zeroize_ctx(), which jitterentropy relies on
/// (crypto/jitterentropy-kcapi.c:106).
pub fn sha3_final(ctx: &mut bindings::sha3_ctx, out: &mut [u8]) {
    let digest_size = ctx.ctx.digest_size as usize;
    let block_size = ctx.ctx.block_size as usize;
    let absorb_offset = ctx.ctx.absorb_offset as usize;

    // The 0x06 domain separator and the 0x80 padding terminator (C :236-237).
    {
        let bytes = state_bytes_mut(&mut ctx.ctx.state);
        bytes[absorb_offset] ^= 0x06;
        bytes[block_size - 1] ^= 0x80;
    }
    keccakf(&mut ctx.ctx.state);
    // memcpy(out, ctx->state.bytes, ctx->digest_size) (C :239).
    out[..digest_size].copy_from_slice(&state_bytes(&ctx.ctx.state)[..digest_size]);
    // sha3_zeroize_ctx (C :241): memzero_explicit of the whole ctx.
    zeroize(ctx);
}

/// shake_squeeze(), mirrors lib/crypto/sha3.c:246-280.
///
/// out holds the full requested XOF output; repeated squeezes laid
/// end-to-end match one big squeeze, the C contract.
pub fn shake_squeeze(ctx: &mut bindings::shake_ctx, out: &mut [u8]) {
    let block_size = ctx.ctx.block_size as usize;
    let mut absorb_offset = ctx.ctx.absorb_offset as usize;
    let mut squeeze_offset = ctx.ctx.squeeze_offset as usize;

    if absorb_offset < block_size {
        // First squeeze: domain separation suffix and padding (C :250-253).
        let bytes = state_bytes_mut(&mut ctx.ctx.state);
        bytes[absorb_offset] ^= 0x1f;
        bytes[block_size - 1] ^= 0x80;
        // Indicate that squeezing has begun and that no output is pending
        // yet (C :255-260).
        absorb_offset = block_size;
        squeeze_offset = block_size;
    }

    let mut done = 0;
    while done < out.len() {
        if squeeze_offset == block_size {
            keccakf(&mut ctx.ctx.state);
            squeeze_offset = 0;
        }
        // min(out_len, block_size - squeeze_offset) (C :265).
        let copy = core::cmp::min(out.len() - done, block_size - squeeze_offset);
        let bytes = state_bytes(&ctx.ctx.state);
        out[done..done + copy].copy_from_slice(&bytes[squeeze_offset..squeeze_offset + copy]);
        done += copy;
        squeeze_offset += copy;
    }
    ctx.ctx.absorb_offset = absorb_offset as u8;
    ctx.ctx.squeeze_offset = squeeze_offset as u8;
}

/// sha3_*_init(), mirrors the four static inlines in include/crypto/sha3.h:
/// zero the whole context and set the digest and block sizes.
pub fn init_ctx(ctx: &mut bindings::sha3_ctx, digest_size: u8, block_size: u8) {
    // *ctx = (struct sha3_ctx){...} in the C zeros every byte first.
    // SAFETY: ctx points at the caller-owned context; init overwrites it
    // wholesale with a valid fresh state.
    unsafe { core::ptr::write_bytes(ctx as *mut bindings::sha3_ctx, 0, 1) };
    ctx.ctx.digest_size = digest_size;
    ctx.ctx.block_size = block_size;
}

/// shake*_init(), mirrors the two static inlines in include/crypto/sha3.h:
/// zero the whole context and set the block size (an XOF has no digest size).
pub fn init_shake_ctx(ctx: &mut bindings::shake_ctx, block_size: u8) {
    // SAFETY: ctx points at the caller-owned context; init overwrites it
    // wholesale with a valid fresh state.
    unsafe { core::ptr::write_bytes(ctx as *mut bindings::shake_ctx, 0, 1) };
    ctx.ctx.block_size = block_size;
}

// The four digest one-shots share the body: a zeroed stack ctx, the two
// header fields, update, final (lib/crypto/sha3.c:312-358).
fn digest(data: &[u8], out: &mut [u8], digest_size: u8, block_size: u8) {
    let mut ctx = core::mem::MaybeUninit::<bindings::sha3_ctx>::zeroed();
    // SAFETY: a zeroed sha3_ctx is valid plain data; init_ctx writes every
    // field the hash reads.
    let ctx = unsafe { &mut *ctx.as_mut_ptr() };
    init_ctx(ctx, digest_size, block_size);
    sha3_update(&mut ctx.ctx, data);
    sha3_final(ctx, out);
}

/// sha3_224(), mirrors lib/crypto/sha3.c:312-322.
///
/// out must hold at least SHA3_224_DIGEST_SIZE bytes, of which exactly
/// SHA3_224_DIGEST_SIZE are written.
pub fn sha3_224(data: &[u8], out: &mut [u8]) {
    digest(
        data,
        out,
        SHA3_224_DIGEST_SIZE as u8,
        SHA3_224_BLOCK_SIZE as u8,
    );
}

/// sha3_256(), mirrors lib/crypto/sha3.c:324-334.
///
/// out must hold at least SHA3_256_DIGEST_SIZE bytes, of which exactly
/// SHA3_256_DIGEST_SIZE are written.
pub fn sha3_256(data: &[u8], out: &mut [u8]) {
    digest(
        data,
        out,
        SHA3_256_DIGEST_SIZE as u8,
        SHA3_256_BLOCK_SIZE as u8,
    );
}

/// sha3_384(), mirrors lib/crypto/sha3.c:336-346.
///
/// out must hold at least SHA3_384_DIGEST_SIZE bytes, of which exactly
/// SHA3_384_DIGEST_SIZE are written.
pub fn sha3_384(data: &[u8], out: &mut [u8]) {
    digest(
        data,
        out,
        SHA3_384_DIGEST_SIZE as u8,
        SHA3_384_BLOCK_SIZE as u8,
    );
}

/// sha3_512(), mirrors lib/crypto/sha3.c:348-358.
///
/// out must hold at least SHA3_512_DIGEST_SIZE bytes, of which exactly
/// SHA3_512_DIGEST_SIZE are written.
pub fn sha3_512(data: &[u8], out: &mut [u8]) {
    digest(
        data,
        out,
        SHA3_512_DIGEST_SIZE as u8,
        SHA3_512_BLOCK_SIZE as u8,
    );
}

/// shake128(), mirrors lib/crypto/sha3.c:360-370.
///
/// out holds the full requested XOF output; every length is supported.
pub fn shake128(data: &[u8], out: &mut [u8]) {
    shake(data, out, SHAKE128_BLOCK_SIZE as u8);
}

/// shake256(), mirrors lib/crypto/sha3.c:372-382.
///
/// out holds the full requested XOF output; every length is supported.
pub fn shake256(data: &[u8], out: &mut [u8]) {
    shake(data, out, SHAKE256_BLOCK_SIZE as u8);
}

// The two SHAKE one-shots share the body: a zeroed stack ctx, the block
// size field, update, squeeze, zeroize (lib/crypto/sha3.c:360-382).
fn shake(data: &[u8], out: &mut [u8], block_size: u8) {
    let mut ctx = core::mem::MaybeUninit::<bindings::shake_ctx>::zeroed();
    // SAFETY: a zeroed shake_ctx is valid plain data; init_shake_ctx writes
    // every field the squeeze reads.
    let ctx = unsafe { &mut *ctx.as_mut_ptr() };
    init_shake_ctx(ctx, block_size);
    sha3_update(&mut ctx.ctx, data);
    shake_squeeze(ctx, out);
    // shake_zeroize_ctx (C :368): memzero_explicit of the whole ctx.
    zeroize(ctx);
}

// memzero_explicit() helper for the final and squeeze paths: volatile
// writes keep the zeroization observable, mirroring the C barrier
// semantics.
fn zeroize<T>(value: &mut T) {
    let bytes = unsafe {
        core::slice::from_raw_parts_mut((value as *mut T).cast::<u8>(), core::mem::size_of::<T>())
    };
    for b in bytes {
        // SAFETY: bytes covers the live value owned by the caller.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}
