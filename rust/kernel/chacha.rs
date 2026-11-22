// SPDX-License-Identifier: GPL-2.0

//! ChaCha and HChaCha stream cipher core (RFC 7539).
//!
//! Counterpart of C's `chacha_crypt()` and `hchacha_block()` from
//! `lib/crypto/chacha.c`, declared in `include/crypto/chacha.h`. The
//! permutation itself mirrors `chacha_permute()`,
//! `chacha_block_generic()` and `hchacha_block_generic()` from
//! `lib/crypto/chacha-block-generic.c`, whose exports stay C because
//! `drivers/char/random.c` calls `chacha20_block()`, their inline
//! wrapper, directly and is out of scope for this unit.
//!
//! The three in-tree consumer files (`crypto/chacha.c` for the
//! chacha20/xchacha12/xchacha20 skciphers, `lib/crypto/chacha20poly1305.c`
//! and its KUnit test) call the two entry points by their C names, which
//! `lib/crypto/chacha.c` forwards here when `CONFIG_RUST` is enabled,
//! so no consumer changes.
//!
//! # Why the C file keeps the algorithm as fallback
//!
//! `chacha_crypt` and `hchacha_block` are `EXPORT_SYMBOL_GPL`
//! (`lib/crypto/chacha.c`), which is what `rust/exports.c` emits, so
//! Rust could carry the exports on its own. What Rust cannot carry is the
//! `CONFIG_RUST=n` build: the consumers are not gated on `CONFIG_RUST`,
//! so a kernel without Rust support still needs the C implementation.
//! `lib/crypto/chacha.c` therefore keeps the C ABI and the original
//! implementation under `#ifndef CONFIG_RUST`, the two-state shape the
//! other merged lib units use. The two transitional `_rs` entry points are
//! published through Rust's automatic GPL export, the same license the C
//! side uses, and are registered in `transition-symbols.md`.
//!
//! # Removal path
//!
//! The C implementation can be deleted once the consumers no longer
//! reference it in the `CONFIG_RUST=n` configuration. Each criterion is
//! rerunnable on the tree:
//!
//! 1. No call sites left: `git grep -nwE 'chacha_crypt|chacha20_crypt|hchacha_block'
//!    -- '*.c' '*.h'` must show only `include/crypto/chacha.h`,
//!    `lib/crypto/chacha.c` and pure comment or doc mentions.
//!    Current: 12 call sites in 3 files (`chacha_crypt` at
//!    `crypto/chacha.c` :66, `hchacha_block` at `crypto/chacha.c` :92,
//!    `lib/crypto/chacha20poly1305.c` 7 x `chacha20_crypt` plus
//!    `hchacha_block` at :46, `lib/crypto/tests/chacha20poly1305_kunit.c`
//!    2 x `chacha20_crypt`).
//! 2. The object is no longer built: `git grep -n 'chacha.o' --
//!    lib/crypto/Makefile` must print nothing (currently the
//!    `libchacha-y := chacha.o` line).
//! 3. The declaration is gone: `git grep -nwE 'chacha_crypt|hchacha_block' --
//!    'include/'` must print nothing.
//! 4. The transitional `_rs` names are gone:
//!    `git grep -n 'chacha_crypt_rs\|hchacha_block_rs' -- rust/ lib/
//!    include/` must print nothing, and the transition-symbol registry
//!    entries are removed.
//! 5. Module ABI: if out-of-tree modules still use the symbols, switch the
//!    functions to `#[export]` before deleting the C file so the
//!    GPL-only exports in ksymtab survive the deletion.
//!
//! # Divergence from C
//!
//! 1. The architecture-accelerated paths are not carried into Rust. With
//!    `CONFIG_RUST=y` the entry points always run the generic permutation,
//!    the `lib/crypto/<arch>/chacha.h` SIMD dispatch (SSSE3/AVX2/AVX512VL
//!    on x86_64, NEON on arm64, and so on) is not selected, and the
//!    `chacha_mod_init_arch()` initcall that enables the SIMD static keys
//!    is dropped. `CONFIG_CRYPTO_LIB_CHACHA_ARCH` additionally depends on
//!    `!RUST`, so the accelerated asm objects are not even compiled into
//!    the `CONFIG_RUST=y` build. Correctness is unchanged; on
//!    SIMD-capable machines the throughput falls back to the generic
//!    path. The C-class table of `design/draft-crypto-algo-candidates.md`
//!    section 3.4 keeps the x86 SIMD/FPU hot paths out of scope; this
//!    unit's two-state adoption is the D13 (T0119) decision.
//! 2. The round-count whitelist warning changes format: C's
//!    `WARN_ON_ONCE(nrounds != 20 && nrounds != 12)` becomes a one-time
//!    `pr_warn_once!` without the WARN stack trace and without the
//!    `TAINT_WARN` bit. The trigger condition and the once semantics are
//!    identical, and the permutation still runs afterwards exactly like
//!    the C side.
//! 3. The keystream xor goes through `crypto_utils::__crypto_xor_rs()`,
//!    the Rust half of the same `__crypto_xor()` the C side reaches
//!    through the `crypto_xor_cpy()` inline. Under
//!    `CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS` both run the same
//!    word-strided loop, so the generated code path matches.

use core::ffi::c_int;
use core::ffi::c_uint;

use crate::{bindings, crypto_utils, pr_warn_once};

/// ChaCha keystream block size in bytes (`CHACHA_BLOCK_SIZE`).
const BLOCK_SIZE: usize = 64;

/// ChaCha state word count (`CHACHA_STATE_WORDS`).
const STATE_WORDS: usize = 16;

/// HChaCha output word count (`HCHACHA_OUT_WORDS`).
const HCHACHA_OUT_WORDS: usize = 8;

/// The ChaCha permutation: `nrounds / 2` double rounds over the state,
/// mirroring `chacha_permute()` in `lib/crypto/chacha-block-generic.c`.
/// Only the 20 and 12 round variants are whitelisted, like the C side.
fn chacha_permute(x: &mut [u32; STATE_WORDS], nrounds: c_int) {
    if nrounds != 20 && nrounds != 12 {
        // C warns once through WARN_ON_ONCE and keeps going; the
        // one-time pr_warn_once! is the Rust equivalent, see the
        // divergence note in the module docs.
        pr_warn_once!("chacha: unsupported number of rounds ({nrounds})\n");
    }

    let mut i = 0;
    while i < nrounds {
        // Column round.
        x[0] = x[0].wrapping_add(x[4]);
        x[12] = (x[12] ^ x[0]).rotate_left(16);
        x[1] = x[1].wrapping_add(x[5]);
        x[13] = (x[13] ^ x[1]).rotate_left(16);
        x[2] = x[2].wrapping_add(x[6]);
        x[14] = (x[14] ^ x[2]).rotate_left(16);
        x[3] = x[3].wrapping_add(x[7]);
        x[15] = (x[15] ^ x[3]).rotate_left(16);

        x[8] = x[8].wrapping_add(x[12]);
        x[4] = (x[4] ^ x[8]).rotate_left(12);
        x[9] = x[9].wrapping_add(x[13]);
        x[5] = (x[5] ^ x[9]).rotate_left(12);
        x[10] = x[10].wrapping_add(x[14]);
        x[6] = (x[6] ^ x[10]).rotate_left(12);
        x[11] = x[11].wrapping_add(x[15]);
        x[7] = (x[7] ^ x[11]).rotate_left(12);

        x[0] = x[0].wrapping_add(x[4]);
        x[12] = (x[12] ^ x[0]).rotate_left(8);
        x[1] = x[1].wrapping_add(x[5]);
        x[13] = (x[13] ^ x[1]).rotate_left(8);
        x[2] = x[2].wrapping_add(x[6]);
        x[14] = (x[14] ^ x[2]).rotate_left(8);
        x[3] = x[3].wrapping_add(x[7]);
        x[15] = (x[15] ^ x[3]).rotate_left(8);

        x[8] = x[8].wrapping_add(x[12]);
        x[4] = (x[4] ^ x[8]).rotate_left(7);
        x[9] = x[9].wrapping_add(x[13]);
        x[5] = (x[5] ^ x[9]).rotate_left(7);
        x[10] = x[10].wrapping_add(x[14]);
        x[6] = (x[6] ^ x[10]).rotate_left(7);
        x[11] = x[11].wrapping_add(x[15]);
        x[7] = (x[7] ^ x[11]).rotate_left(7);

        // Diagonal round.
        x[0] = x[0].wrapping_add(x[5]);
        x[15] = (x[15] ^ x[0]).rotate_left(16);
        x[1] = x[1].wrapping_add(x[6]);
        x[12] = (x[12] ^ x[1]).rotate_left(16);
        x[2] = x[2].wrapping_add(x[7]);
        x[13] = (x[13] ^ x[2]).rotate_left(16);
        x[3] = x[3].wrapping_add(x[4]);
        x[14] = (x[14] ^ x[3]).rotate_left(16);

        x[10] = x[10].wrapping_add(x[15]);
        x[5] = (x[5] ^ x[10]).rotate_left(12);
        x[11] = x[11].wrapping_add(x[12]);
        x[6] = (x[6] ^ x[11]).rotate_left(12);
        x[8] = x[8].wrapping_add(x[13]);
        x[7] = (x[7] ^ x[8]).rotate_left(12);
        x[9] = x[9].wrapping_add(x[14]);
        x[4] = (x[4] ^ x[9]).rotate_left(12);

        x[0] = x[0].wrapping_add(x[5]);
        x[15] = (x[15] ^ x[0]).rotate_left(8);
        x[1] = x[1].wrapping_add(x[6]);
        x[12] = (x[12] ^ x[1]).rotate_left(8);
        x[2] = x[2].wrapping_add(x[7]);
        x[13] = (x[13] ^ x[2]).rotate_left(8);
        x[3] = x[3].wrapping_add(x[4]);
        x[14] = (x[14] ^ x[3]).rotate_left(8);

        x[10] = x[10].wrapping_add(x[15]);
        x[5] = (x[5] ^ x[10]).rotate_left(7);
        x[11] = x[11].wrapping_add(x[12]);
        x[6] = (x[6] ^ x[11]).rotate_left(7);
        x[8] = x[8].wrapping_add(x[13]);
        x[7] = (x[7] ^ x[8]).rotate_left(7);
        x[9] = x[9].wrapping_add(x[14]);
        x[4] = (x[4] ^ x[9]).rotate_left(7);

        i += 2;
    }
}

/// Generate one keystream block and increment the block counter, mirroring
/// `chacha_block_generic()` in `lib/crypto/chacha-block-generic.c`.
fn chacha_block(state: &mut bindings::chacha_state, out: &mut [u8; BLOCK_SIZE], nrounds: c_int) {
    let mut permuted = state.x;

    chacha_permute(&mut permuted, nrounds);

    for (i, word) in permuted.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.wrapping_add(state.x[i]).to_le_bytes());
    }

    state.x[12] = state.x[12].wrapping_add(1);

    zeroize(&mut permuted);
}

/// XOR `size` bytes of `src` with `stream` into `dst`,
/// the `crypto_xor_cpy()` call of `chacha_crypt_generic()`. Under
/// `CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS` the callee runs the same
/// word-strided loop the inline fast path would.
fn xor_cpy(dst: *mut u8, src: *const u8, stream: &[u8], size: usize) {
    // SAFETY: dst points to size writable bytes, src and stream each to
    // size readable bytes, the crypto_xor_cpy contract the C caller
    // maintains; __crypto_xor_rs allows dst to alias a source.
    unsafe { crypto_utils::__crypto_xor_rs(dst, src, stream.as_ptr(), size as c_uint) };
}

/// `memzero_explicit()` helper: volatile writes keep the zeroization
/// observable, mirroring the C barrier semantics.
fn zeroize<T>(value: &mut T) {
    let bytes = unsafe {
        core::slice::from_raw_parts_mut((value as *mut T).cast::<u8>(), core::mem::size_of::<T>())
    };
    for b in bytes {
        // SAFETY: bytes covers the live value owned by the caller.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}

/// The C ABI half of `chacha_crypt()`. Do not call it directly; call
/// `chacha_crypt()` or the `chacha20_crypt()` inline instead.
///
/// # Safety
///
/// * `state` must point to a state matrix the caller owns for the
///   duration of the call, initialized as `chacha_init()` documents.
/// * `dst` must point to `bytes` writable bytes.
/// * `src` must point to `bytes` readable bytes and may alias
///   `dst`.
/// * `nrounds` must be 12 or 20.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chacha_crypt_rs(
    state: *mut bindings::chacha_state,
    dst: *mut u8,
    src: *const u8,
    bytes: usize,
    nrounds: c_int,
) {
    let mut dst = dst;
    let mut src = src;
    let mut bytes = bytes;
    let mut stream = [0u8; BLOCK_SIZE];

    // SAFETY: the caller owns the state matrix for the duration of the
    // call, so forming the exclusive reference here is sound.
    let state = unsafe { &mut *state };

    while bytes >= BLOCK_SIZE {
        chacha_block(state, &mut stream, nrounds);
        xor_cpy(dst, src, &stream, BLOCK_SIZE);
        bytes -= BLOCK_SIZE;
        // SAFETY: bytes was >= BLOCK_SIZE before the subtraction, so the
        // pointers may advance by BLOCK_SIZE inside the caller's buffers.
        unsafe {
            dst = dst.add(BLOCK_SIZE);
            src = src.add(BLOCK_SIZE);
        }
    }

    if bytes != 0 {
        chacha_block(state, &mut stream, nrounds);
        xor_cpy(dst, src, &stream, bytes);
    }
}

/// The C ABI half of `hchacha_block()`. Do not call it directly; call
/// `hchacha_block()` instead.
///
/// # Safety
///
/// * `state` must point to a state matrix valid for the duration of the
///   call, initialized as `chacha_init()` documents.
/// * `out` must point to at least `HCHACHA_OUT_WORDS` writable
///   words.
/// * `nrounds` must be 12 or 20.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hchacha_block_rs(
    state: *const bindings::chacha_state,
    out: *mut u32,
    nrounds: c_int,
) {
    // SAFETY: the caller keeps the state matrix alive and unmodified for
    // the duration of the call.
    let state = unsafe { &*state };
    let mut permuted = state.x;

    chacha_permute(&mut permuted, nrounds);

    // SAFETY: the caller guarantees HCHACHA_OUT_WORDS writable words.
    let out = unsafe { core::slice::from_raw_parts_mut(out, HCHACHA_OUT_WORDS) };
    out[0..4].copy_from_slice(&permuted[0..4]);
    out[4..8].copy_from_slice(&permuted[12..16]);

    zeroize(&mut permuted);
}
