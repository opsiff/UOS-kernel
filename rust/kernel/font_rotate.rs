// SPDX-License-Identifier: GPL-2.0

//! Glyph and font-data rotation for the kernel's soft fonts.
//!
//! Counterpart of the four entry points of `lib/fonts/font_rotate.c`
//! (`font_glyph_rotate_90()`, `font_glyph_rotate_180()`,
//! `font_glyph_rotate_270()` and `font_data_rotate()`), declared in
//! `include/linux/font.h`. The in-tree consumers live in
//! `drivers/video/fbdev/core/` and call them through the C ABI, so the
//! calls keep working unchanged through the C shell.
//!
//! # Why the C file keeps the algorithm as fallback
//!
//! All four `font_rotate` exports are `EXPORT_SYMBOL_GPL`
//! (`lib/fonts/font_rotate.c`), which is what `rust/exports.c` emits,
//! so Rust could carry the exports on its own. What Rust cannot carry is
//! the `CONFIG_RUST=n` build: `fbcon_cw.c`, `fbcon_ud.c`,
//! `fbcon_ccw.c` and `fbcon_rotate.c` are not gated on `RUST`, so a
//! kernel without Rust support still needs the C implementation.
//! `lib/fonts/font_rotate.c` therefore keeps the C ABI and the original
//! implementation under `#ifndef CONFIG_RUST`, the two-state shape the
//! other merged lib units use. This is the A2 shape of the project's lib
//! harvest candidates scheme (its section 1), not the permanent C ABI of
//! `lib/sort.c` (whose exports are non-GPL and force a permanent
//! C-side implementation): every font_rotate export is GPL-only, so the
//! end state is whole-file deletion once the consumers are migrated.
//!
//! # Removal path
//!
//! The C implementation can be deleted once the consumers no longer
//! reference it in the `CONFIG_RUST=n` configuration. Each criterion is
//! rerunnable on the tree:
//!
//! 1. No call sites left: `git grep -nwF -e font_glyph_rotate_90 -e
//!    font_glyph_rotate_180 -e font_glyph_rotate_270 -e
//!    font_data_rotate -- '*.c' '*.h'` must show only
//!    `include/linux/font.h`, `lib/fonts/font_rotate.c` and pure
//!    comment or doc mentions. Current: 4 call sites in 4 files
//!    (`drivers/video/fbdev/core/fbcon_cw.c:293`,
//!    `fbcon_ud.c:340`, `fbcon_ccw.c:310`, `fbcon_rotate.c:41`).
//! 2. The object is no longer built: `git grep -n 'font_rotate.o' --
//!    lib/fonts/Makefile` must print nothing (currently line 6 of the
//!    `font-$(CONFIG_FRAMEBUFFER_CONSOLE_ROTATION)` assignment).
//! 3. The declarations are gone: `git grep -nw -e font_glyph_rotate_90
//!    -e font_glyph_rotate_180 -e font_glyph_rotate_270 -e
//!    font_data_rotate -- '*.h'` must print nothing.
//! 4. The transitional `_rs` names are gone: `git grep -n
//!    'font_glyph_rotate_90_rs\|font_glyph_rotate_180_rs\|
//!    font_glyph_rotate_270_rs\|font_data_rotate_rs' -- rust/ lib/` must
//!    print nothing, and the transition-symbol registry entries are
//!    removed.
//! 5. Module ABI: if out-of-tree modules still use the symbols, switch the
//!    functions to `#[export]` before deleting the C file so the
//!    GPL-only exports in ksymtab survive the deletion.
//!
//! Suggested order: migrate the four call sites in `drivers/video/fbdev/
//! core/` to a safe Rust API, then delete the C file and the
//! `lib/fonts/Makefile` entry, and finally rename the `_rs` entry
//! points.
//!
//! # Divergence from C
//!
//! The unsigned arithmetic that wraps in C is spelled out with
//! `wrapping_add`, `wrapping_sub` and `wrapping_mul` so the results
//! stay bit-identical; the three `memset()` calls become
//! `core::ptr::write_bytes()` and the `memcpy()` call becomes
//! `core::ptr::copy_nonoverlapping()`. `font_data_rotate_rs()`
//! allocates through `KVec` (the `Kmalloc` allocator), the same
//! memory `kmalloc_array()` returns, and mirrors its zero-size
//! `ZERO_SIZE_PTR` result so `IS_ERR(ret)` agrees with the C side.

use core::ffi::{c_uint, c_void};

use crate::alloc::flags::GFP_KERNEL;
use crate::alloc::KVec;
use crate::error::code::{EINVAL, ENOMEM};

/// Pitch in bits, rounded up to a full byte: `round_up(width, 8)`.
///
/// This is the bit-coordinate pitch, exactly like the C side's own
/// `font_glyph_bit_pitch()` in lib/fonts/font_rotate.c; it is only
/// used for bit indexing, never for byte sizes.
fn glyph_bit_pitch(width: c_uint) -> c_uint {
    // The C side uses the round_up() macro, which is
    // (((width) - 1) | 7) + 1 in wrapping unsigned arithmetic.
    (width.wrapping_sub(1) | 7).wrapping_add(1)
}

/// Size of a glyph in bytes: `font_glyph_pitch(width) * vpitch`.
///
/// This mirrors include/linux/font.h verbatim:
/// `font_glyph_pitch(width)` is `DIV_ROUND_UP(width, 8)`, i.e.
/// `(width + 7) / 8` in wrapping `u32` arithmetic (bytes per
/// scanline), and `font_glyph_size()` multiplies it by `vpitch`.
/// Note this is the BYTE pitch, not the bit pitch of
/// `glyph_bit_pitch()` above: the two differ by a factor of 8.
fn glyph_size(width: c_uint, vpitch: c_uint) -> c_uint {
    (width.wrapping_add(7) / 8).wrapping_mul(vpitch)
}

/// Computes the byte index and the bit mask of the glyph bit at
/// (`x`, `y`): `off = y * bit_pitch + x`, the mask is
/// `0x80 >> (off % 8)` (MSB has position 0, LSB has position 7),
/// returns `off / 8`.
fn glyph_pos(x: c_uint, y: c_uint, bit_pitch: c_uint, bit: &mut u8) -> c_uint {
    let off = y.wrapping_mul(bit_pitch).wrapping_add(x);
    let bit_shift = off % 8;

    *bit = 0x80 >> bit_shift; /* MSB has position 0, LSB has position 7 */

    off / 8
}

/// Tests the glyph bit at (`x`, `y`).
///
/// # Safety
///
/// The call sites keep the resulting byte index within the
/// `bit_pitch / 8 * height` readable bytes behind `glyph`
/// (`bit_pitch` counts bits per scanline, so `bit_pitch / 8` is the
/// byte pitch the `font_glyph_size()` contract uses).
unsafe fn glyph_test_bit(glyph: *const u8, x: c_uint, y: c_uint, bit_pitch: c_uint) -> bool {
    let mut bit = 0;
    let i = glyph_pos(x, y, bit_pitch, &mut bit);

    // SAFETY: the caller keeps `i` within the `bit_pitch / 8 * height`
    // readable bytes behind `glyph` (see the call sites in the
    // rotation loops), and `bit` is initialized for the byte load.
    (unsafe { *glyph.add(i as usize) } & bit) != 0
}

/// Sets the glyph bit at (`x`, `y`).
///
/// # Safety
///
/// The call sites keep the resulting byte index within the
/// `bit_pitch / 8 * height` writable bytes behind `glyph`
/// (`bit_pitch` counts bits per scanline, so `bit_pitch / 8` is the
/// byte pitch the `font_glyph_size()` contract uses).
unsafe fn glyph_set_bit(glyph: *mut u8, x: c_uint, y: c_uint, bit_pitch: c_uint) {
    let mut bit = 0;
    let i = glyph_pos(x, y, bit_pitch, &mut bit);

    // SAFETY: the caller keeps `i` within the `bit_pitch / 8 * height`
    // writable bytes behind `glyph` (see the call sites in the
    // rotation loops), and `bit` is initialized for the byte store.
    unsafe { *glyph.add(i as usize) |= bit };
}

/// Rotates one glyph by 90 degrees clockwise in place (`glyph` read,
/// `out` written), mirroring `__font_glyph_rotate_90()`.
fn rotate_90_inner(glyph: *const u8, width: c_uint, height: c_uint, out: *mut u8) {
    let shift = 8u32.wrapping_sub(height % 8) & 7;
    let bit_pitch = glyph_bit_pitch(width);
    let out_bit_pitch = glyph_bit_pitch(height);

    for y in 0..height {
        for x in 0..width {
            // SAFETY: `glyph` points to `glyph_size(width, height)`
            // readable bytes (caller contract). The byte index is
            // `(y * bit_pitch + x) / 8`, at most
            // `(height * bit_pitch - 1) / 8` with `x < width` and
            // `y < height`, which is below `glyph_size(width, height)`.
            if unsafe { glyph_test_bit(glyph, x, y, bit_pitch) } {
                let x_out = out_bit_pitch
                    .wrapping_sub(1)
                    .wrapping_sub(y)
                    .wrapping_sub(shift);

                // SAFETY: `out` points to `glyph_size(height, width)`
                // writable bytes (caller contract). `x_out` is
                // `height - 1 - y` (the shift and the pitch cancel),
                // so `x < width` with `x_out < height` keeps the byte
                // index `(x * out_bit_pitch + x_out) / 8` below
                // `width * out_bit_pitch / 8`, which is
                // `glyph_size(height, width)`.
                unsafe { glyph_set_bit(out, x_out, x, out_bit_pitch) };
            }
        }
    }
}

/// Rotates one glyph by 180 degrees in place (`glyph` read, `out`
/// written), mirroring `__font_glyph_rotate_180()`.
fn rotate_180_inner(glyph: *const u8, width: c_uint, height: c_uint, out: *mut u8) {
    let shift = 8u32.wrapping_sub(width % 8) & 7;
    let bit_pitch = glyph_bit_pitch(width);

    for y in 0..height {
        for x in 0..width {
            // SAFETY: `glyph` points to `glyph_size(width, height)`
            // readable bytes (caller contract). The byte index is
            // `(y * bit_pitch + x) / 8`, at most
            // `(height * bit_pitch - 1) / 8` with `x < width` and
            // `y < height`, which is below `glyph_size(width, height)`.
            if unsafe { glyph_test_bit(glyph, x, y, bit_pitch) } {
                let x_out = bit_pitch
                    .wrapping_sub(1)
                    .wrapping_sub(x)
                    .wrapping_sub(shift);
                let y_out = height.wrapping_sub(1).wrapping_sub(y);

                // SAFETY: `out` points to `glyph_size(width, height)`
                // writable bytes (caller contract). `x_out` is
                // `width - 1 - x` (the shift and the pitch cancel) and
                // `y_out` is `height - 1 - y`, so the byte index
                // `(y_out * bit_pitch + x_out) / 8` stays below
                // `height * bit_pitch / 8`, which is
                // `glyph_size(width, height)`.
                unsafe { glyph_set_bit(out, x_out, y_out, bit_pitch) };
            }
        }
    }
}

/// Rotates one glyph by 270 degrees clockwise in place (`glyph` read,
/// `out` written), mirroring `__font_glyph_rotate_270()`.
fn rotate_270_inner(glyph: *const u8, width: c_uint, height: c_uint, out: *mut u8) {
    let shift = 8u32.wrapping_sub(width % 8) & 7;
    let bit_pitch = glyph_bit_pitch(width);
    let out_bit_pitch = glyph_bit_pitch(height);

    for y in 0..height {
        for x in 0..width {
            // SAFETY: `glyph` points to `glyph_size(width, height)`
            // readable bytes (caller contract). The byte index is
            // `(y * bit_pitch + x) / 8`, at most
            // `(height * bit_pitch - 1) / 8` with `x < width` and
            // `y < height`, which is below `glyph_size(width, height)`.
            if unsafe { glyph_test_bit(glyph, x, y, bit_pitch) } {
                let x_out = bit_pitch
                    .wrapping_sub(1)
                    .wrapping_sub(x)
                    .wrapping_sub(shift);

                // SAFETY: `out` points to `glyph_size(height, width)`
                // writable bytes (caller contract). `x_out` is
                // `width - 1 - x` (the shift and the pitch cancel),
                // so `x_out < width` with `y < height` keeps the byte
                // index `(x_out * out_bit_pitch + y) / 8` below
                // `width * out_bit_pitch / 8`, which is
                // `glyph_size(height, width)`.
                unsafe { glyph_set_bit(out, y, x_out, out_bit_pitch) };
            }
        }
    }
}

/// The C ABI half of `font_glyph_rotate_90()`.
///
/// This is the transitional `_rs` entry point: with `CONFIG_RUST=y` the
/// C export in `lib/fonts/font_rotate.c` forwards here; with
/// `CONFIG_RUST=n` the original C implementation stays as the fallback.
/// Do not call it directly; call `font_glyph_rotate_90()` instead.
///
/// # Safety
///
/// * `glyph` must point to `font_glyph_size(width, height)` readable
///   bytes.
/// * `out` must point to `font_glyph_size(height, width)` writable
///   bytes.
///
/// `font_glyph_size(w, h)` is `font_glyph_pitch(w) * h` and
/// `font_glyph_pitch(w)` is `(w + 7) / 8`, both in wrapping `u32`
/// arithmetic.
#[no_mangle]
pub unsafe extern "C" fn font_glyph_rotate_90_rs(
    glyph: *const u8,
    width: c_uint,
    height: c_uint,
    out: *mut u8,
) {
    // SAFETY: the caller guarantees `out` points to
    // `glyph_size(height, width)` writable bytes (the size flips
    // width and height), and the byte count below matches exactly.
    unsafe { core::ptr::write_bytes(out, 0, glyph_size(height, width) as usize) };

    rotate_90_inner(glyph, width, height, out);
}

/// The C ABI half of `font_glyph_rotate_180()`.
///
/// This is the transitional `_rs` entry point: with `CONFIG_RUST=y` the
/// C export in `lib/fonts/font_rotate.c` forwards here; with
/// `CONFIG_RUST=n` the original C implementation stays as the fallback.
/// Do not call it directly; call `font_glyph_rotate_180()` instead.
///
/// # Safety
///
/// * `glyph` must point to `font_glyph_size(width, height)` readable
///   bytes.
/// * `out` must point to `font_glyph_size(width, height)` writable
///   bytes.
#[no_mangle]
pub unsafe extern "C" fn font_glyph_rotate_180_rs(
    glyph: *const u8,
    width: c_uint,
    height: c_uint,
    out: *mut u8,
) {
    // SAFETY: the caller guarantees `out` points to
    // `glyph_size(width, height)` writable bytes, and the byte count
    // below matches exactly.
    unsafe { core::ptr::write_bytes(out, 0, glyph_size(width, height) as usize) };

    rotate_180_inner(glyph, width, height, out);
}

/// The C ABI half of `font_glyph_rotate_270()`.
///
/// This is the transitional `_rs` entry point: with `CONFIG_RUST=y` the
/// C export in `lib/fonts/font_rotate.c` forwards here; with
/// `CONFIG_RUST=n` the original C implementation stays as the fallback.
/// Do not call it directly; call `font_glyph_rotate_270()` instead.
///
/// # Safety
///
/// * `glyph` must point to `font_glyph_size(width, height)` readable
///   bytes.
/// * `out` must point to `font_glyph_size(height, width)` writable
///   bytes.
#[no_mangle]
pub unsafe extern "C" fn font_glyph_rotate_270_rs(
    glyph: *const u8,
    width: c_uint,
    height: c_uint,
    out: *mut u8,
) {
    // SAFETY: the caller guarantees `out` points to
    // `glyph_size(height, width)` writable bytes (the size flips
    // width and height), and the byte count below matches exactly.
    unsafe { core::ptr::write_bytes(out, 0, glyph_size(height, width) as usize) };

    rotate_270_inner(glyph, width, height, out);
}

/// The C ABI half of `font_data_rotate()`.
///
/// This is the transitional `_rs` entry point: with `CONFIG_RUST=y` the
/// C export in `lib/fonts/font_rotate.c` forwards here; with
/// `CONFIG_RUST=n` the original C implementation stays as the fallback.
/// Do not call it directly; call `font_data_rotate()` instead.
///
/// The returned buffer is plain `Kmalloc` memory, meant to be released
/// by C with `kfree()`, exactly like the `kmalloc_array()` result of
/// the C implementation.
///
/// # Safety
///
/// * `fd` must point to `charcount * font_glyph_size(width, height)`
///   readable bytes (`font_data_buf(fd)` is a plain cast in C).
/// * `buf` must be null or a pointer previously returned by this
///   function (or `font_data_rotate()`), and `bufsize` must be null
///   or a valid pointer to a `size_t`.
#[no_mangle]
pub unsafe extern "C" fn font_data_rotate_rs(
    fd: *const u8,
    width: c_uint,
    height: c_uint,
    charcount: c_uint,
    steps: c_uint,
    buf: *mut u8,
    bufsize: *mut usize,
) -> *mut u8 {
    // font_data_buf(fd) is an identity cast in include/linux/font.h.
    let mut src: *const u8 = fd;
    let s_cellsize = glyph_size(width, height);
    let steps = steps % 4;

    let d_cellsize = match steps {
        0 | 2 => s_cellsize,
        // The remaining values are 1 and 3, which flip width and height.
        _ => glyph_size(height, width),
    };

    // check_mul_overflow(charcount, d_cellsize, &size) in the C side
    // passes unsigned int operands and a size_t* destination, and the
    // compiler builtin checks overflow in the destination precision:
    // the u32 product is widened first and only a size_t overflow
    // returns true (verified against gcc: cc=0xFFFFFFFF, cs=8 gives
    // ovf=0, size=34359738360 on x86_64). On 64-bit two u32 factors
    // can never overflow size_t, so the EINVAL path only exists for
    // 32-bit builds; the 64-bit large-size path fails in the
    // allocation below with ENOMEM, exactly like kmalloc_array().
    let (size, overflowed) = (charcount as usize).overflowing_mul(d_cellsize as usize);
    if overflowed {
        return EINVAL.to_ptr();
    }

    let mut buf = buf;
    // The C side only dereferences *bufsize when both buf and bufsize
    // are non-null, the same short-circuit as here.
    let alloc_needed = if buf.is_null() || bufsize.is_null() {
        true
    } else {
        // SAFETY: `bufsize` is non-null in this branch, and the caller
        // guarantees it points to a valid `size_t`.
        size > unsafe { *bufsize }
    };

    let mut dst = if alloc_needed {
        // kmalloc_array(charcount, d_cellsize, GFP_KERNEL): the same
        // Kmalloc memory KVec allocates, plus the zero-size
        // ZERO_SIZE_PTR result kmalloc_array() returns
        // (include/linux/slab.h defines ZERO_SIZE_PTR as (void *)16).
        let p = if size == 0 {
            core::ptr::without_provenance_mut(16)
        } else {
            let v = match KVec::<u8>::with_capacity(size, GFP_KERNEL) {
                Ok(v) => v,
                Err(_) => return ENOMEM.to_ptr(),
            };
            let (ptr, _, _) = v.into_raw_parts();
            ptr
        };

        // The old buffer is released only after the new allocation
        // succeeded, the same order as the C side.
        if !buf.is_null() {
            // SAFETY: `buf` is a pointer the caller obtained from a
            // previous `font_data_rotate()` call; `kfree()` handles
            // NULL and ZERO_SIZE_PTR.
            unsafe { crate::bindings::kfree(buf.cast::<c_void>()) };
        }
        buf = p;
        if !bufsize.is_null() {
            // SAFETY: `bufsize` is non-null in this branch, and the
            // caller guarantees it points to a valid `size_t`.
            unsafe { *bufsize = size };
        }
        p
    } else {
        buf
    };

    match steps {
        0 => {
            // memcpy(dst, src, size)
            // SAFETY: `dst` has `size` writable bytes (freshly
            // allocated, or the caller's buffer with `*bufsize >=
            // size`), `src` points to the font data with
            // `charcount * s_cellsize >= size` readable bytes, and the
            // regions do not overlap here because this arm only runs
            // when the buffer was freshly allocated (a caller passing
            // `buf` into the source font data violates the contract on
            // the C side in exactly the same way).
            unsafe { core::ptr::copy_nonoverlapping(src, dst, size) };
        }
        1 | 2 | 3 => {
            // memset(dst, 0, size)
            // SAFETY: `dst` has `size` writable bytes as above.
            unsafe { core::ptr::write_bytes(dst, 0, size) };

            for _ in 0..charcount {
                // SAFETY: iteration `i` reads `[i * s_cellsize, (i +
                // 1) * s_cellsize)` of the font data (within `charcount
                // * s_cellsize` readable bytes) and writes `[i *
                // d_cellsize, (i + 1) * d_cellsize)` of `dst` (within
                // `size` writable bytes), so every rotation call stays
                // in bounds.
                match steps {
                    1 => rotate_90_inner(src, width, height, dst),
                    2 => rotate_180_inner(src, width, height, dst),
                    _ => rotate_270_inner(src, width, height, dst),
                }
                src = src.wrapping_add(s_cellsize as usize);
                dst = dst.wrapping_add(d_cellsize as usize);
            }
        }
        // `steps` was reduced modulo 4 above, so this arm is
        // unreachable; C's switch has no default either and falls
        // through to return `buf` unchanged.
        _ => {}
    }

    buf
}
