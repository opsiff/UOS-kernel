// SPDX-License-Identifier: GPL-2.0

//! GF(2^128) polynomial hashing library: GHASH and POLYVAL.
//!
//! Counterpart of lib/crypto/gf128hash.c, declared in
//! include/crypto/gf128hash.h.
//!
//! # Why the C file stays
//!
//! All six entry points are EXPORT_SYMBOL_GPL
//! (lib/crypto/gf128hash.c), so rust/exports.c could carry the
//! exports on its own. What Rust cannot carry is the CONFIG_RUST=n
//! build: the in-tree consumers are not gated on RUST:
//!
//! crypto/gcm.c       (ghash_preparekey, ghash_update, ghash_final)
//! crypto/hctr2.c     (polyval_preparekey, polyval_update, polyval_final)
//! lib/crypto/aes.c   (polyval_preparekey, polyval_update, polyval_final)
//!
//! plus the two in-tree KUnit tests lib/crypto/tests/ghash_kunit.c and
//! lib/crypto/tests/polyval_kunit.c. The C file therefore keeps the C ABI
//! and the original implementation under #else, the A2 shape of the
//! project's lib harvest candidates scheme (its section 1). All six
//! exports are GPL-only, so the end state is whole-file deletion, not the
//! permanent shim lib/sort.c keeps.
//!
//! # Architecture-optimized implementations
//!
//! CONFIG_CRYPTO_LIB_GF128HASH_ARCH (arm, arm64, ppc64, riscv, s390,
//! x86_64) pulls per-arch assembly cores into the libgf128hash composite
//! object. Their dispatch uses C-only machinery: DEFINE_STATIC_KEY_FALSE,
//! static_branch_likely(), kernel_fpu_begin()/end() and the per-arch
//! headers lib/crypto/<arch>/gf128hash.h, whose static helpers fall back
//! to the C generic helpers below them. That whole layer stays C in both
//! states. Under CONFIG_RUST=y and CONFIG_CRYPTO_LIB_GF128HASH_ARCH=y the
//! six trampolines in lib/crypto/gf128hash.c (gf128hash_ghash_mul,
//! gf128hash_ghash_blocks, gf128hash_polyval_mul,
//! gf128hash_polyval_blocks, gf128hash_ghash_preparekey,
//! gf128hash_polyval_preparekey) mirror the six dispatch points of the C
//! file, and this module calls them through the bindings. Without the
//! arch layer the generic bodies below are used instead. The generic
//! path is therefore Rust-owned in both configurations; only the arch
//! cores and their C-only dispatch stay C.
//!
//! # Layout contract
//!
//! struct ghash_key, struct polyval_key, struct ghash_ctx and
//! struct polyval_ctx are allocated by the callers (the consumers and the
//! KUnit tests above initialize them with the ghash_init()/polyval_init()
//! inline helpers from include/crypto/gf128hash.h) and the C arch cores
//! read the key layouts the per-arch headers define (h_powers on
//! arm64/x86, htable on ppc64, h_raw on riscv/s390). This module uses
//! bindings::ghash_key and friends verbatim, so both states and all arch
//! combinations share one layout definition.
//!
//! # Divergences from C
//!
//! - CONFIG_ARCH_SUPPORTS_INT128 selects between a u128-based clmul64()
//!   and a 32-bit Karatsuba clmul64() in C. Rust always has u128, so only
//!   the u128 body is ported; the 32-bit body stays C for the non-Rust
//!   build.
//! - unaligned loads and stores use Rust's read_unaligned() /
//!   write_unaligned(), matching the C get_unaligned()/put_unaligned()
//!   semantics.
//! - memzero_explicit() on the contexts is spelled as the volatile-write
//!   zeroize() loop used by chacha.rs, mirroring the C barrier semantics.
//!
//! # Removal path
//!
//! The C implementation can be deleted once every consumer below is
//! migrated. Each criterion is rerunnable on the tree:
//!
//! 1. No real call sites left (comment and doc references excluded):
//!    git grep -nwE 'ghash|polyval' -- '*.c' '*.h' must show only
//!    lib/crypto/, include/crypto/gf128hash.h and pure comment or doc
//!    mentions. Current: crypto/gcm.c, crypto/hctr2.c, lib/crypto/aes.c
//!    plus the two KUnit tests.
//! 2. The object is no longer built: git grep -n 'gf128hash' --
//!    lib/crypto/Makefile must print nothing (currently lines 171-193).
//! 3. Both files are gone: test ! -e lib/crypto/gf128hash.c and
//!    test ! -e include/crypto/gf128hash.h must succeed.
//! 4. The transitional _rs names are gone: git grep -n '_rs' --
//!    rust/kernel/gf128hash.rs lib/crypto/gf128hash.c
//!    include/crypto/gf128hash.h must print nothing, and the
//!    transition-symbols.md entries are removed.
//! 5. Module ABI: if out-of-tree modules still use the symbols, switch
//!    the six functions to #[export] before deleting the C file so the
//!    GPL-only exports in ksymtab survive the deletion.
//!
//! Suggested order: add safe Rust APIs over slices, migrate the three
//! consumers and the two KUnit tests to the Rust API, then delete the C
//! file, the header and the lib/crypto/Makefile entry, and finally
//! rename the _rs entry points.

use crate::bindings;

/// Block size of both hashes in bytes (GHASH_BLOCK_SIZE ==
/// POLYVAL_BLOCK_SIZE in include/crypto/gf128hash.h).
const BLOCK_SIZE: usize = 16;

// Layout sanity: both element and context layouts are shared with C (see
// the layout contract above); these asserts fail the build if bindgen
// ever changes them. The context sizes hold on 64-bit targets, where the
// key pointer is 8 bytes (4 on 32-bit targets).
const _: () = {
    assert!(core::mem::size_of::<bindings::polyval_elem>() == 16);
    #[cfg(target_pointer_width = "64")]
    assert!(core::mem::size_of::<bindings::ghash_ctx>() == 32);
    #[cfg(target_pointer_width = "64")]
    assert!(core::mem::size_of::<bindings::polyval_ctx>() == 32);
};

// ---- polyval_elem access (bindgen keeps the anonymous union nested) ----

/// Read the lo half of an element in native byte order.
///
/// # Safety
///
/// e must point to a readable, initialized element.
unsafe fn elem_lo(e: *const bindings::polyval_elem) -> u64 {
    // SAFETY: caller contract.
    u64::from_le(unsafe { (*e).__bindgen_anon_1.__bindgen_anon_1.lo })
}

/// Read the hi half of an element in native byte order.
///
/// # Safety
///
/// e must point to a readable, initialized element.
unsafe fn elem_hi(e: *const bindings::polyval_elem) -> u64 {
    // SAFETY: caller contract.
    u64::from_le(unsafe { (*e).__bindgen_anon_1.__bindgen_anon_1.hi })
}

/// Write both halves of an element from native byte order.
///
/// # Safety
///
/// e must point to a writable element.
#[cfg(not(CONFIG_CRYPTO_LIB_GF128HASH_ARCH))]
unsafe fn elem_set(e: *mut bindings::polyval_elem, lo: u64, hi: u64) {
    // SAFETY: caller contract.
    unsafe {
        (*e).__bindgen_anon_1.__bindgen_anon_1.lo = lo.to_le();
        (*e).__bindgen_anon_1.__bindgen_anon_1.hi = hi.to_le();
    }
}

/// XOR a data byte into the accumulator (ghash byte order: reversed).
///
/// # Safety
///
/// acc must point to a writable, initialized element.
unsafe fn acc_xor_byte_ghash(acc: *mut bindings::polyval_elem, i: usize, b: u8) {
    // SAFETY: caller contract; i is a byte index into the 16-byte union
    // member.
    unsafe {
        (*acc).__bindgen_anon_1.bytes[BLOCK_SIZE - 1 - i] ^= b;
    }
}

/// XOR a data byte into the accumulator (polyval byte order: forward).
///
/// # Safety
///
/// acc must point to a writable, initialized element.
unsafe fn acc_xor_byte_polyval(acc: *mut bindings::polyval_elem, i: usize, b: u8) {
    // SAFETY: caller contract; i is a byte index into the 16-byte union
    // member.
    unsafe {
        (*acc).__bindgen_anon_1.bytes[i] ^= b;
    }
}

// ---- Generic bodies (arch layer off) ----

/// Do a 64 x 64 => 128 bit carryless multiplication (clmul64(), the
/// CONFIG_ARCH_SUPPORTS_INT128 body). Returns (out_lo, out_hi).
#[cfg(not(CONFIG_CRYPTO_LIB_GF128HASH_ARCH))]
fn clmul64(a: u64, b: u64) -> (u64, u64) {
    let a0 = a & 0x1111_1111_1111_1110;
    let a1 = a & 0x2222_2222_2222_2220;
    let a2 = a & 0x4444_4444_4444_4440;
    let a3 = a & 0x8888_8888_8888_8880;

    let b0 = b & 0x1111_1111_1111_1111;
    let b1 = b & 0x2222_2222_2222_2222;
    let b2 = b & 0x4444_4444_4444_4444;
    let b3 = b & 0x8888_8888_8888_8888;

    let c0 = (a0 as u128 * b0 as u128)
        ^ (a1 as u128 * b3 as u128)
        ^ (a2 as u128 * b2 as u128)
        ^ (a3 as u128 * b1 as u128);
    let c1 = (a0 as u128 * b1 as u128)
        ^ (a1 as u128 * b0 as u128)
        ^ (a2 as u128 * b3 as u128)
        ^ (a3 as u128 * b2 as u128);
    let c2 = (a0 as u128 * b2 as u128)
        ^ (a1 as u128 * b1 as u128)
        ^ (a2 as u128 * b0 as u128)
        ^ (a3 as u128 * b3 as u128);
    let c3 = (a0 as u128 * b3 as u128)
        ^ (a1 as u128 * b2 as u128)
        ^ (a2 as u128 * b1 as u128)
        ^ (a3 as u128 * b0 as u128);

    let e0 = 0u64.wrapping_sub(a & 1) & b;
    let e1 = 0u64.wrapping_sub((a >> 1) & 1) & b;
    let e2 = 0u64.wrapping_sub((a >> 2) & 1) & b;
    let e3 = 0u64.wrapping_sub((a >> 3) & 1) & b;
    let extra_lo = e0 ^ (e1 << 1) ^ (e2 << 2) ^ (e3 << 3);
    let extra_hi = (e1 >> 63) ^ (e2 >> 62) ^ (e3 >> 61);

    let out_lo = ((c0 as u64) & 0x1111_1111_1111_1111)
        ^ ((c1 as u64) & 0x2222_2222_2222_2222)
        ^ ((c2 as u64) & 0x4444_4444_4444_4444)
        ^ ((c3 as u64) & 0x8888_8888_8888_8888)
        ^ extra_lo;
    let out_hi = ((c0 >> 64) as u64 & 0x1111_1111_1111_1111)
        ^ ((c1 >> 64) as u64 & 0x2222_2222_2222_2222)
        ^ ((c2 >> 64) as u64 & 0x4444_4444_4444_4444)
        ^ ((c3 >> 64) as u64 & 0x8888_8888_8888_8888)
        ^ extra_hi;
    (out_lo, out_hi)
}

/// polyval_mul_generic(): compute a = a * b * x^-128 in the POLYVAL field.
///
/// # Safety
///
/// a must point to a writable, initialized element; b to a readable one.
#[cfg(not(CONFIG_CRYPTO_LIB_GF128HASH_ARCH))]
unsafe fn polyval_mul_generic(a: *mut bindings::polyval_elem, b: *const bindings::polyval_elem) {
    // SAFETY: caller contract.
    unsafe {
        let (c0, mut c1) = clmul64(elem_lo(a), elem_lo(b));
        let (mut c2, mut c3) = clmul64(elem_hi(a), elem_hi(b));
        let (mut mi0, mut mi1) = clmul64(elem_lo(a) ^ elem_hi(a), elem_lo(b) ^ elem_hi(b));
        mi0 ^= c0 ^ c2;
        mi1 ^= c1 ^ c3;
        c1 ^= mi0;
        c2 ^= mi1;

        c1 ^= (c0 << 63) ^ (c0 << 62) ^ (c0 << 57);
        c2 ^= c0 ^ (c0 >> 1) ^ (c0 >> 2) ^ (c0 >> 7);
        c2 ^= (c1 << 63) ^ (c1 << 62) ^ (c1 << 57);
        c3 ^= c1 ^ (c1 >> 1) ^ (c1 >> 2) ^ (c1 >> 7);

        elem_set(a, c2, c3);
    }
}

/// ghash_blocks_generic(): absorb nblocks full GHASH blocks.
///
/// # Safety
///
/// acc and key must point to initialized elements; data to nblocks * 16
/// readable bytes.
#[cfg(not(CONFIG_CRYPTO_LIB_GF128HASH_ARCH))]
unsafe fn ghash_blocks_generic(
    acc: *mut bindings::polyval_elem,
    key: *const bindings::polyval_elem,
    mut data: *const u8,
    mut nblocks: usize,
) {
    loop {
        // SAFETY: data covers nblocks * 16 readable bytes (caller).
        unsafe {
            elem_set(
                acc,
                elem_lo(acc) ^ u64::from_be(core::ptr::read_unaligned(data.add(8).cast::<u64>())),
                elem_hi(acc) ^ u64::from_be(core::ptr::read_unaligned(data.cast::<u64>())),
            );
        }
        // SAFETY: caller contract.
        unsafe { polyval_mul_generic(acc, key) };
        data = unsafe { data.add(BLOCK_SIZE) };
        nblocks -= 1;
        if nblocks == 0 {
            break;
        }
    }
}

/// polyval_blocks_generic(): absorb nblocks full POLYVAL blocks.
///
/// # Safety
///
/// acc and key must point to initialized elements; data to nblocks * 16
/// readable bytes.
#[cfg(not(CONFIG_CRYPTO_LIB_GF128HASH_ARCH))]
unsafe fn polyval_blocks_generic(
    acc: *mut bindings::polyval_elem,
    key: *const bindings::polyval_elem,
    mut data: *const u8,
    mut nblocks: usize,
) {
    loop {
        // SAFETY: data covers nblocks * 16 readable bytes (caller).
        unsafe {
            elem_set(
                acc,
                elem_lo(acc) ^ u64::from_le(core::ptr::read_unaligned(data.cast::<u64>())),
                elem_hi(acc) ^ u64::from_le(core::ptr::read_unaligned(data.add(8).cast::<u64>())),
            );
        }
        // SAFETY: caller contract.
        unsafe { polyval_mul_generic(acc, key) };
        data = unsafe { data.add(BLOCK_SIZE) };
        nblocks -= 1;
        if nblocks == 0 {
            break;
        }
    }
}

/// ghash_key_to_polyval(): convert the key from GHASH format to POLYVAL
/// format.
///
/// # Safety
///
/// key must point to a writable ghash_key; in to 16 readable bytes.
#[cfg(not(CONFIG_CRYPTO_LIB_GF128HASH_ARCH))]
unsafe fn ghash_key_to_polyval(key: *mut bindings::ghash_key, input: *const u8) {
    // SAFETY: caller contract.
    unsafe {
        let hi = u64::from_be(core::ptr::read_unaligned(input.cast::<u64>()));
        let lo = u64::from_be(core::ptr::read_unaligned(input.add(8).cast::<u64>()));
        let mask = (hi as i64 >> 63) as u64;

        let hi = (hi << 1) ^ (lo >> 63) ^ (mask & (0xc2u64 << 56));
        let lo = (lo << 1) ^ (mask & 1);
        elem_set(&raw mut (*key).h, lo, hi);
    }
}

// ---- Dispatch points (arch layer on: C trampolines, off: generic) ----

/// ghash_mul(): multiply the accumulator by the key.
///
/// # Safety
///
/// ctx must point to an initialized ghash_ctx with a live key pointer.
unsafe fn ghash_mul(ctx: *mut bindings::ghash_ctx) {
    #[cfg(CONFIG_CRYPTO_LIB_GF128HASH_ARCH)]
    // SAFETY: ctx is an initialized context with a live key (caller
    // contract); the C trampoline mirrors the static ghash_mul() dispatch.
    unsafe {
        bindings::gf128hash_ghash_mul(&raw mut (*ctx).acc, (*ctx).key);
    }

    #[cfg(not(CONFIG_CRYPTO_LIB_GF128HASH_ARCH))]
    // SAFETY: ctx is an initialized context with a live key; h is the
    // ghash_key POLYVAL-format field under this configuration.
    unsafe {
        polyval_mul_generic(&raw mut (*ctx).acc, &(*(*ctx).key).h);
    }
}

/// polyval_mul(): multiply the accumulator by the key.
///
/// # Safety
///
/// ctx must point to an initialized polyval_ctx with a live key pointer.
unsafe fn polyval_mul(ctx: *mut bindings::polyval_ctx) {
    #[cfg(CONFIG_CRYPTO_LIB_GF128HASH_ARCH)]
    // SAFETY: ctx is an initialized context with a live key (caller
    // contract); the C trampoline mirrors the static polyval_mul()
    // dispatch.
    unsafe {
        bindings::gf128hash_polyval_mul(&raw mut (*ctx).acc, (*ctx).key);
    }

    #[cfg(not(CONFIG_CRYPTO_LIB_GF128HASH_ARCH))]
    // SAFETY: ctx is an initialized context with a live key; h is the
    // polyval_key field under this configuration.
    unsafe {
        polyval_mul_generic(&raw mut (*ctx).acc, &(*(*ctx).key).h);
    }
}

/// ghash_blocks(): absorb nblocks (>= 1) full GHASH blocks.
///
/// # Safety
///
/// ctx must point to an initialized ghash_ctx with a live key pointer;
/// data to nblocks * 16 readable bytes.
unsafe fn ghash_blocks(ctx: *mut bindings::ghash_ctx, data: *const u8, nblocks: usize) {
    #[cfg(CONFIG_CRYPTO_LIB_GF128HASH_ARCH)]
    // SAFETY: caller contract; the C trampoline mirrors the static
    // ghash_blocks() dispatch.
    unsafe {
        bindings::gf128hash_ghash_blocks(&raw mut (*ctx).acc, (*ctx).key, data, nblocks);
    }

    #[cfg(not(CONFIG_CRYPTO_LIB_GF128HASH_ARCH))]
    // SAFETY: caller contract.
    unsafe {
        ghash_blocks_generic(&raw mut (*ctx).acc, &(*(*ctx).key).h, data, nblocks);
    }
}

/// polyval_blocks(): absorb nblocks (>= 1) full POLYVAL blocks.
///
/// # Safety
///
/// ctx must point to an initialized polyval_ctx with a live key pointer;
/// data to nblocks * 16 readable bytes.
unsafe fn polyval_blocks(ctx: *mut bindings::polyval_ctx, data: *const u8, nblocks: usize) {
    #[cfg(CONFIG_CRYPTO_LIB_GF128HASH_ARCH)]
    // SAFETY: caller contract; the C trampoline mirrors the static
    // polyval_blocks() dispatch.
    unsafe {
        bindings::gf128hash_polyval_blocks(&raw mut (*ctx).acc, (*ctx).key, data, nblocks);
    }

    #[cfg(not(CONFIG_CRYPTO_LIB_GF128HASH_ARCH))]
    // SAFETY: caller contract.
    unsafe {
        polyval_blocks_generic(&raw mut (*ctx).acc, &(*(*ctx).key).h, data, nblocks);
    }
}

/// memzero_explicit() spelling used by this module: volatile writes keep
/// the zeroization observable, mirroring the C barrier semantics (the
/// chacha.rs idiom).
fn zeroize<T>(value: &mut T) {
    let bytes = unsafe {
        core::slice::from_raw_parts_mut((value as *mut T).cast::<u8>(), core::mem::size_of::<T>())
    };
    for b in bytes {
        // SAFETY: bytes covers the live value owned by the caller.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}

// ---- C ABI entry points ----

/// ghash_preparekey(), C ABI entry point, see include/crypto/gf128hash.h.
///
/// # Safety
///
/// Same caller contract as C: key points to a writable struct ghash_key,
/// raw_key to GHASH_BLOCK_SIZE readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ghash_preparekey_rs(key: *mut bindings::ghash_key, raw_key: *const u8) {
    #[cfg(CONFIG_CRYPTO_LIB_GF128HASH_ARCH)]
    // SAFETY: caller contract; the C trampoline mirrors the
    // ghash_preparekey() dispatch (arch key format where defined).
    unsafe {
        bindings::gf128hash_ghash_preparekey(key, raw_key);
    }

    #[cfg(not(CONFIG_CRYPTO_LIB_GF128HASH_ARCH))]
    // SAFETY: caller contract.
    unsafe {
        ghash_key_to_polyval(key, raw_key);
    }
}

/// polyval_preparekey(), C ABI entry point, see include/crypto/gf128hash.h.
///
/// # Safety
///
/// Same caller contract as C: key points to a writable struct
/// polyval_key, raw_key to POLYVAL_BLOCK_SIZE readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn polyval_preparekey_rs(
    key: *mut bindings::polyval_key,
    raw_key: *const u8,
) {
    #[cfg(CONFIG_CRYPTO_LIB_GF128HASH_ARCH)]
    // SAFETY: caller contract; the C trampoline mirrors the
    // polyval_preparekey() dispatch (h_powers precompute where defined).
    unsafe {
        bindings::gf128hash_polyval_preparekey(key, raw_key);
    }

    #[cfg(not(CONFIG_CRYPTO_LIB_GF128HASH_ARCH))]
    // SAFETY: caller contract; memcpy(key->h.bytes, raw_key, 16).
    unsafe {
        core::ptr::copy_nonoverlapping(raw_key, (*key).h.__bindgen_anon_1.bytes.as_mut_ptr(), 16);
    }
}

/// ghash_update(), C ABI entry point, see include/crypto/gf128hash.h.
///
/// # Safety
///
/// Same caller contract as C: ctx points to an initialized ghash_ctx,
/// data to len readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ghash_update_rs(
    ctx: *mut bindings::ghash_ctx,
    mut data: *const u8,
    mut len: usize,
) {
    // SAFETY: caller contract.
    unsafe {
        if (*ctx).partial != 0 {
            let mut n = core::cmp::min(len, BLOCK_SIZE - (*ctx).partial);

            len -= n;
            while n != 0 {
                n -= 1;
                // SAFETY: data points into the readable range the caller
                // passed.
                let b = *data;
                data = data.add(1);
                acc_xor_byte_ghash(&raw mut (*ctx).acc, (*ctx).partial, b);
                (*ctx).partial += 1;
            }
            if (*ctx).partial < BLOCK_SIZE {
                return;
            }
            ghash_mul(ctx);
        }
        if len >= BLOCK_SIZE {
            let nblocks = len / BLOCK_SIZE;

            ghash_blocks(ctx, data, nblocks);
            data = data.add(len & !(BLOCK_SIZE - 1));
            len &= BLOCK_SIZE - 1;
        }
        for i in 0..len {
            // SAFETY: data points into the readable range the caller
            // passed.
            acc_xor_byte_ghash(&raw mut (*ctx).acc, i, *data.add(i));
        }
        (*ctx).partial = len;
    }
}

/// polyval_update(), C ABI entry point, see include/crypto/gf128hash.h.
///
/// # Safety
///
/// Same caller contract as C: ctx points to an initialized polyval_ctx,
/// data to len readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn polyval_update_rs(
    ctx: *mut bindings::polyval_ctx,
    mut data: *const u8,
    mut len: usize,
) {
    // SAFETY: caller contract.
    unsafe {
        if (*ctx).partial != 0 {
            let mut n = core::cmp::min(len, BLOCK_SIZE - (*ctx).partial);

            len -= n;
            while n != 0 {
                n -= 1;
                // SAFETY: data points into the readable range the caller
                // passed.
                let b = *data;
                data = data.add(1);
                acc_xor_byte_polyval(&raw mut (*ctx).acc, (*ctx).partial, b);
                (*ctx).partial += 1;
            }
            if (*ctx).partial < BLOCK_SIZE {
                return;
            }
            polyval_mul(ctx);
        }
        if len >= BLOCK_SIZE {
            let nblocks = len / BLOCK_SIZE;

            polyval_blocks(ctx, data, nblocks);
            data = data.add(len & !(BLOCK_SIZE - 1));
            len &= BLOCK_SIZE - 1;
        }
        for i in 0..len {
            // SAFETY: data points into the readable range the caller
            // passed.
            acc_xor_byte_polyval(&raw mut (*ctx).acc, i, *data.add(i));
        }
        (*ctx).partial = len;
    }
}

/// ghash_final(), C ABI entry point, see include/crypto/gf128hash.h.
///
/// # Safety
///
/// Same caller contract as C: ctx points to an initialized ghash_ctx,
/// out to GHASH_BLOCK_SIZE writable bytes. Zeroizes ctx on return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ghash_final_rs(ctx: *mut bindings::ghash_ctx, out: *mut u8) {
    // SAFETY: caller contract.
    unsafe {
        if (*ctx).partial != 0 {
            ghash_mul(ctx);
        }
        // polyval_acc_to_ghash().
        let hi = elem_hi(&(*ctx).acc);
        let lo = elem_lo(&(*ctx).acc);
        // SAFETY: out points to GHASH_BLOCK_SIZE writable bytes (caller).
        core::ptr::write_unaligned(out.cast::<u64>(), hi.to_be());
        core::ptr::write_unaligned(out.add(8).cast::<u64>(), lo.to_be());
        zeroize(&mut *ctx);
    }
}

/// polyval_final(), C ABI entry point, see include/crypto/gf128hash.h.
///
/// # Safety
///
/// Same caller contract as C: ctx points to an initialized polyval_ctx,
/// out to POLYVAL_BLOCK_SIZE writable bytes. Zeroizes ctx on return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn polyval_final_rs(ctx: *mut bindings::polyval_ctx, out: *mut u8) {
    // SAFETY: caller contract.
    unsafe {
        if (*ctx).partial != 0 {
            polyval_mul(ctx);
        }
        // memcpy(out, &ctx->acc, POLYVAL_BLOCK_SIZE).
        // SAFETY: out points to POLYVAL_BLOCK_SIZE writable bytes
        // (caller).
        core::ptr::copy_nonoverlapping((*ctx).acc.__bindgen_anon_1.bytes.as_ptr(), out, BLOCK_SIZE);
        zeroize(&mut *ctx);
    }
}
