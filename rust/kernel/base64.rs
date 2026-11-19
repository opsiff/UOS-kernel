// SPDX-License-Identifier: GPL-2.0

//! Base64 encoding and decoding with multiple variants.
//!
//! Counterpart of C's `base64_encode()` and `base64_decode()` from
//! `lib/base64.c`, declared in `include/linux/base64.h`.
//!
//! # Why the C file keeps the algorithm as fallback
//!
//! Both entry points are `EXPORT_SYMBOL_GPL` (`lib/base64.c`), which is
//! what `rust/exports.c` emits, so Rust could carry the exports on its own.
//! What Rust cannot carry is the `CONFIG_RUST=n` build: five in-tree `.c`
//! consumers (eight call sites) plus the KUnit test call these symbols and
//! none of them is gated on `RUST`:
//!
//! ```text
//! drivers/nvme/common/auth.c   (2 sites)
//! fs/ceph/crypto.c             (2 sites)
//! fs/ceph/dir.c                (1 site)
//! fs/ceph/inode.c              (1 site)
//! fs/crypto/fname.c            (2 sites)
//! lib/tests/base64_kunit.c     (15 sites)
//! ```
//!
//! `lib/base64.c` therefore keeps the C ABI and the original implementation
//! under `#ifndef CONFIG_RUST`, the two-state shape the other merged lib
//! units use. This is the A2 shape of the project's lib harvest candidates
//! scheme (its section 1), not the permanent C ABI of `lib/sort.c` (whose
//! exports are non-GPL and force a permanent C-side implementation): both
//! base64 exports are GPL-only, so the end state is whole-file deletion,
//! not a permanent shim.
//!
//! # Removal path
//!
//! The C implementation can be deleted once every consumer below is migrated.
//! Each criterion is rerunnable on the tree:
//!
//! 1. No real call sites left (comment and doc references excluded):
//!    `git grep -nwF -e base64_encode -e base64_decode -- '*.c' '*.h'`
//!    must show only `lib/base64.c`, `include/linux/base64.h` and pure
//!    comment or doc mentions (like fs/ceph/mds_client.c's note about
//!    decoding in place). Current: 8 call sites in 5 `.c` files plus 15
//!    in the KUnit file.
//! 2. No consumer includes the header:
//!    `git grep -l 'linux/base64.h'` must list only
//!    `include/linux/base64.h` itself.
//! 3. The object is no longer built unconditionally:
//!    `git grep -n 'base64.o' -- lib/Makefile` must print nothing
//!    (currently `lib/Makefile` line 59).
//! 4. Both files are gone: `test ! -e lib/base64.c` and
//!    `test ! -e include/linux/base64.h` must succeed.
//! 5. The transitional `_rs` names are gone:
//!    `git grep -n 'base64_.*_rs' -- rust/ lib/` must print nothing, and
//!    the transition-symbol registry entries are removed.
//! 6. Module ABI: if out-of-tree modules still use the symbols, switch the
//!    two functions to `#[export]` before deleting the C file so the
//!    GPL-only export in ksymtab survives the deletion.
//!
//! Suggested order: add safe Rust APIs over slices, migrate the 8 call sites,
//! migrate `lib/tests/base64_kunit.c` to the Rust API, then delete the C
//! file, the header and the `lib/Makefile` entry, and finally rename the
//! `_rs` entry points.
//!
//! # Divergence from C: out-of-range variant
//!
//! C indexes `base64_tables[variant]` with no bounds check, so a variant
//! outside the three enumerators reads out of bounds. Here the lookup
//! returns an error instead: `base64_encode_rs` yields 0 and
//! `base64_decode_rs` yields -1. No in-tree caller can reach this, as
//! `enum base64_variant` has three enumerators, but the guard turns
//! undefined behaviour into a defined result.
//!
//! Negative `srclen` stays out of contract in both implementations, exactly
//! like the C side: the safety contract below requires `srclen >= 0`.

use core::ffi::{c_char, c_int, c_uint};

/// `BASE64_STD`, RFC 4648 standard alphabet (`include/linux/base64.h`).
pub const BASE64_STD: c_uint = 0;
/// `BASE64_URLSAFE`, RFC 4648 base64url alphabet (`include/linux/base64.h`).
pub const BASE64_URLSAFE: c_uint = 1;
/// `BASE64_IMAP`, RFC 3501 alphabet (`include/linux/base64.h`).
pub const BASE64_IMAP: c_uint = 2;

/// Alphabet tables, in `enum base64_variant` order (`lib/base64.c`).
const TABLES: [&[u8; 64]; 3] = [
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,",
];

/// Builds one reverse map, matching `BASE64_REV_INIT()` in `lib/base64.c`.
const fn build_rev(ch62: u8, ch63: u8) -> [i8; 256] {
    let mut m = [-1i8; 256];
    let mut v = 0x20usize;
    while v < 0x80 {
        let c = v as u8;
        m[v] = if c >= b'A' && c <= b'Z' {
            (c - b'A') as i8
        } else if c >= b'a' && c <= b'z' {
            (c - b'a') as i8 + 26
        } else if c >= b'0' && c <= b'9' {
            (c - b'0') as i8 + 52
        } else if c == ch62 {
            62
        } else if c == ch63 {
            63
        } else {
            -1
        };
        v += 1;
    }
    m
}

/// Reverse maps, in `enum base64_variant` order (`lib/base64.c`).
const REV_MAPS: [[i8; 256]; 3] = [
    build_rev(b'+', b'/'),
    build_rev(b'-', b'_'),
    build_rev(b'+', b','),
];

/// Base64-encode `src` into `dst`; returns the encoded length.
///
/// # Safety
///
/// * `src` must point to `srclen` readable bytes, `srclen >= 0`.
/// * `dst` must have room for the encoded length: with `padding=false`
///   exactly `BASE64_CHARS(srclen)` bytes, with `padding=true`
///   `4 * srclen.div_ceil(3)` bytes, the padded length that rounds each
///   three-byte group up to four characters. The in-tree callers follow
///   this split: the `padding=true` site sizes by the padded formula,
///   the `padding=false` sites by `BASE64_CHARS()`.
/// * `variant` may be any `c_uint`; values outside the three enumerators
///   are defined to return 0 without touching `dst`, which turns the C
///   side's out-of-bounds table read into a defined result.
#[no_mangle]
pub unsafe extern "C" fn base64_encode_rs(
    src: *const u8,
    srclen: c_int,
    dst: *mut c_char,
    padding: bool,
    variant: c_uint,
) -> c_int {
    let Some(table) = TABLES.get(variant as usize) else {
        return 0;
    };
    let start = dst;
    let mut cp = dst;
    let mut sp = src;
    let mut left = srclen;

    // SAFETY: the caller guarantees `left` readable bytes at `sp` and room
    // for `BASE64_CHARS(srclen)` bytes at `dst`; `cp` advances at most
    // that far.
    unsafe {
        while left >= 3 {
            let ac = ((*sp as u32) << 16) | ((*sp.add(1) as u32) << 8) | (*sp.add(2) as u32);
            *cp = table[(ac >> 18) as usize] as c_char;
            cp = cp.add(1);
            *cp = table[((ac >> 12) & 0x3f) as usize] as c_char;
            cp = cp.add(1);
            *cp = table[((ac >> 6) & 0x3f) as usize] as c_char;
            cp = cp.add(1);
            *cp = table[(ac & 0x3f) as usize] as c_char;
            cp = cp.add(1);
            sp = sp.add(3);
            left -= 3;
        }

        match left {
            2 => {
                let ac = ((*sp as u32) << 16) | ((*sp.add(1) as u32) << 8);
                *cp = table[(ac >> 18) as usize] as c_char;
                cp = cp.add(1);
                *cp = table[((ac >> 12) & 0x3f) as usize] as c_char;
                cp = cp.add(1);
                *cp = table[((ac >> 6) & 0x3f) as usize] as c_char;
                cp = cp.add(1);
                if padding {
                    *cp = b'=' as c_char;
                    cp = cp.add(1);
                }
            }
            1 => {
                let ac = (*sp as u32) << 16;
                *cp = table[(ac >> 18) as usize] as c_char;
                cp = cp.add(1);
                *cp = table[((ac >> 12) & 0x3f) as usize] as c_char;
                cp = cp.add(1);
                if padding {
                    *cp = b'=' as c_char;
                    cp = cp.add(1);
                    *cp = b'=' as c_char;
                    cp = cp.add(1);
                }
            }
            _ => {}
        }

        cp.offset_from(start) as c_int
    }
}

/// Decode Base64 `src` into `dst`; returns the decoded length or `-1`
/// if the input is not valid Base64.
///
/// # Safety
///
/// * `src` must point to `srclen` readable bytes, `srclen >= 0`.
/// * `dst` must have room for `srclen` bytes.
/// * `variant` may be any `c_uint`; values outside the three enumerators
///   are defined to return -1 without touching `dst`, which turns the C
///   side's out-of-bounds table read into a defined result.
#[no_mangle]
pub unsafe extern "C" fn base64_decode_rs(
    src: *const u8,
    srclen: c_int,
    dst: *mut u8,
    padding: bool,
    variant: c_uint,
) -> c_int {
    let Some(rev) = REV_MAPS.get(variant as usize) else {
        return -1;
    };
    let start = dst;
    let mut bp = dst;
    let mut sp = src;
    let mut left = srclen;
    let mut pad = padding;

    // SAFETY: the caller guarantees `left` readable bytes at `sp` and
    // `srclen` writable bytes at `dst`; every 4 input bytes yield at most
    // 3 output bytes, and the tail paths write at most 2.
    unsafe {
        while left >= 4 {
            let i0 = rev[*sp as usize] as i32;
            let i1 = rev[*sp.add(1) as usize] as i32;
            let i2 = rev[*sp.add(2) as usize] as i32;
            let i3 = rev[*sp.add(3) as usize] as i32;
            let val = (i0 << 18) | (i1 << 12) | (i2 << 6) | i3;

            if val < 0 {
                // Only a single trailing '=' group is accepted, and only
                // when the caller said the input carries padding.
                if !pad || left != 4 || *sp.add(3) != b'=' {
                    return -1;
                }
                pad = false;
                left = if *sp.add(2) == b'=' { 2 } else { 3 };
                break;
            }

            *bp = (val >> 16) as u8;
            bp = bp.add(1);
            *bp = (val >> 8) as u8;
            bp = bp.add(1);
            *bp = val as u8;
            bp = bp.add(1);
            sp = sp.add(4);
            left -= 4;
        }

        if left == 0 {
            return bp.offset_from(start) as c_int;
        }
        if pad || left == 1 {
            return -1;
        }

        let mut val = ((rev[*sp as usize] as i32) << 12) | ((rev[*sp.add(1) as usize] as i32) << 6);

        if left == 2 {
            // Rejects an invalid character (negative) or non-zero spare bits.
            if (val as u32) & 0x8000_03ff != 0 {
                return -1;
            }
            *bp = (val >> 10) as u8;
            bp = bp.add(1);
        } else {
            val |= rev[*sp.add(2) as usize] as i32;
            if (val as u32) & 0x8000_0003 != 0 {
                return -1;
            }
            *bp = (val >> 10) as u8;
            bp = bp.add(1);
            *bp = (val >> 2) as u8;
            bp = bp.add(1);
        }

        bp.offset_from(start) as c_int
    }
}
