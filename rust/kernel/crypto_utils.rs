// SPDX-License-Identifier: GPL-2.0

//! Crypto library XOR of byte arrays with alignment-aware strides.
//!
//! Counterpart of C's `__crypto_xor()` from `lib/crypto/utils.c`,
//! declared in `include/crypto/utils.h`. The two static inline wrappers
//! `crypto_xor()` and `crypto_xor_cpy()` in that header forward here
//! whenever the size is not a compile-time constant multiple of the word
//! size, or whenever unaligned access is not efficient, so the 155 call
//! sites in 40 files keep working unchanged through the C shell.
//!
//! # Why the C file keeps the algorithm as fallback
//!
//! `__crypto_xor` is `EXPORT_SYMBOL_GPL` (`lib/crypto/utils.c`),
//! which is what `rust/exports.c` emits, so Rust could carry the export
//! on its own. What Rust cannot carry is the `CONFIG_RUST=n` build: the
//! two inlines are not gated on `RUST`, so a kernel without Rust support
//! still needs the C implementation. `lib/crypto/utils.c` therefore
//! keeps the C ABI and the original implementation under
//! `#ifndef CONFIG_RUST`, the two-state shape the other merged lib
//! units use. This is the A2 shape of the project's lib harvest
//! candidates scheme (its section 1), not the permanent C ABI of
//! `lib/sort.c` (whose exports are non-GPL and force a permanent
//! C-side implementation): the only utils export is GPL-only, so the end
//! state is whole-file deletion once the header inlines are migrated.
//!
//! # Removal path
//!
//! The C implementation can be deleted once the header inlines no longer
//! reference it in the `CONFIG_RUST=n` configuration. Each criterion is
//! rerunnable on the tree:
//!
//! 1. No call sites left: `git grep -nwF -e crypto_xor -e crypto_xor_cpy
//!    -- '*.c' '*.h'` must show only `include/crypto/utils.h`,
//!    `lib/crypto/utils.c` and pure comment or doc mentions.
//!    Current: 155 call sites in 40 files.
//! 2. The object is no longer built: `git grep -n 'utils.o' --
//!    lib/crypto/Makefile` must print nothing (currently line 20 of the
//!    `libcryptoutils-y` assignment).
//! 3. The declaration is gone: `git grep -nw '__crypto_xor' -- '*.h'`
//!    must print nothing.
//! 4. The transitional `_rs` name is gone:
//!    `git grep -n '__crypto_xor_rs' -- rust/ lib/` must print nothing,
//!    and the transition-symbol registry entry is removed.
//! 5. Module ABI: if out-of-tree modules still use the symbol, switch the
//!    function to `#[export]` before deleting the C file so the
//!    GPL-only export in ksymtab survives the deletion.
//!
//! Suggested order: migrate the 155 call sites in the inlines to a safe
//! Rust API, then delete the C file and the `lib/crypto/Makefile` entry,
//! and finally rename the `_rs` entry point.
//!
//! # Divergence from C
//!
//! None. The loop structure, the relative-alignment computation and the
//! stride selection mirror `lib/crypto/utils.c` operation for
//! operation, including the `CONFIG_64BIT` and
//! `CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS` branches. The only change
//! is mechanical: the C side dereferences cast pointers directly on the
//! non-unaligned path, which is sound because the head loop stops only
//! once `dst` is a multiple of `relalign`, and `src1` and `src2`
//! share that alignment by construction. The Rust side keeps the same
//! accesses through raw pointers under the same guarantee.

use core::ffi::c_uint;

/// XOR `len` bytes of `src1` and `src2` into `dst` with
/// alignment-aware strides.
///
/// This is the C ABI half of `__crypto_xor()`. Do not call it directly;
/// call `crypto_xor()` or `crypto_xor_cpy()` instead, whose inline
/// fast path forwards here only when the size is not a compile-time
/// constant multiple of the word size.
///
/// # Safety
///
/// * `dst` must point to `len` writable bytes.
/// * `src1` and `src2` must each point to `len` readable bytes.
/// * `dst` may alias one of the sources.
#[no_mangle]
pub unsafe extern "C" fn __crypto_xor_rs(
    dst: *mut u8,
    src1: *const u8,
    src2: *const u8,
    len: c_uint,
) {
    let mut dst = dst;
    let mut src1 = src1;
    let mut src2 = src2;
    let mut len = len;

    // The relative alignment of the three pointers, a power of two up to
    // the word size, or 0 when unaligned access is efficient. Mirrors the
    // relalign computation of lib/crypto/utils.c.
    #[cfg(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS)]
    let relalign = 0usize;
    #[cfg(not(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS))]
    let relalign = {
        let size = core::mem::size_of::<usize>();
        let d = ((dst as usize ^ src1 as usize) | (dst as usize ^ src2 as usize)) & (size - 1);
        if d != 0 {
            1 << d.trailing_zeros()
        } else {
            size
        }
    };

    // SAFETY: the caller guarantees len readable bytes at src1 and src2
    // and len writable bytes at dst; each loop advances the three
    // pointers and decrements len by the same amount, so the guarantee
    // holds for every access below. The stride accesses on the
    // non-unaligned path are aligned: the head loop stops only once dst
    // is a multiple of relalign, and src1 and src2 share that alignment
    // by construction of relalign.
    unsafe {
        #[cfg(not(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS))]
        while ((dst as usize) & (relalign - 1)) != 0 && len > 0 {
            *dst = *src1 ^ *src2;
            dst = dst.add(1);
            src1 = src1.add(1);
            src2 = src2.add(1);
            len -= 1;
        }

        #[cfg(CONFIG_64BIT)]
        while len >= 8 && (relalign & 7) == 0 {
            #[cfg(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS)]
            {
                let l = core::ptr::read_unaligned(src1.cast::<u64>())
                    ^ core::ptr::read_unaligned(src2.cast::<u64>());
                core::ptr::write_unaligned(dst.cast::<u64>(), l);
            }
            #[cfg(not(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS))]
            {
                *dst.cast::<u64>() = *src1.cast::<u64>() ^ *src2.cast::<u64>();
            }
            dst = dst.add(8);
            src1 = src1.add(8);
            src2 = src2.add(8);
            len -= 8;
        }

        while len >= 4 && (relalign & 3) == 0 {
            #[cfg(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS)]
            {
                let l = core::ptr::read_unaligned(src1.cast::<u32>())
                    ^ core::ptr::read_unaligned(src2.cast::<u32>());
                core::ptr::write_unaligned(dst.cast::<u32>(), l);
            }
            #[cfg(not(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS))]
            {
                *dst.cast::<u32>() = *src1.cast::<u32>() ^ *src2.cast::<u32>();
            }
            dst = dst.add(4);
            src1 = src1.add(4);
            src2 = src2.add(4);
            len -= 4;
        }

        while len >= 2 && (relalign & 1) == 0 {
            #[cfg(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS)]
            {
                let l = core::ptr::read_unaligned(src1.cast::<u16>())
                    ^ core::ptr::read_unaligned(src2.cast::<u16>());
                core::ptr::write_unaligned(dst.cast::<u16>(), l);
            }
            #[cfg(not(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS))]
            {
                *dst.cast::<u16>() = *src1.cast::<u16>() ^ *src2.cast::<u16>();
            }
            dst = dst.add(2);
            src1 = src1.add(2);
            src2 = src2.add(2);
            len -= 2;
        }

        while len > 0 {
            *dst = *src1 ^ *src2;
            dst = dst.add(1);
            src1 = src1.add(1);
            src2 = src2.add(1);
            len -= 1;
        }
    }
}
