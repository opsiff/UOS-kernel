// SPDX-License-Identifier: GPL-2.0

//! Cursor glyph generation for the kernel's soft fonts.
//!
//! Counterpart of C's `font_glyph_cursor()` from `lib/fonts/font_cursor.c`,
//! declared in `include/linux/font.h`. The in-tree consumer
//! `drivers/video/fbdev/core/fbcon.c` calls it through the C ABI, so the
//! call keeps working unchanged through the C shell.
//!
//! # Why the C file keeps the algorithm as fallback
//!
//! `font_glyph_cursor` is `EXPORT_SYMBOL_GPL` (`lib/fonts/font_cursor.c`),
//! which is what `rust/exports.c` emits, so Rust could carry the export
//! on its own. What Rust cannot carry is the `CONFIG_RUST=n` build:
//! `fbcon.c` is not gated on `RUST`, so a kernel without Rust support
//! still needs the C implementation. `lib/fonts/font_cursor.c` therefore
//! keeps the C ABI and the original implementation under
//! `#ifndef CONFIG_RUST`, the two-state shape the other merged lib
//! units use. This is the A2 shape of the project's lib harvest
//! candidates scheme (its section 1), not the permanent C ABI of
//! `lib/sort.c` (whose exports are non-GPL and force a permanent
//! C-side implementation): the only font_cursor export is GPL-only, so
//! the end state is whole-file deletion once the consumer is migrated.
//!
//! # Removal path
//!
//! The C implementation can be deleted once the consumer no longer
//! references it in the `CONFIG_RUST=n` configuration. Each criterion is
//! rerunnable on the tree:
//!
//! 1. No call sites left: `git grep -nwF -e font_glyph_cursor -- '*.c'
//!    '*.h'` must show only `include/linux/font.h`,
//!    `lib/fonts/font_cursor.c` and pure comment or doc mentions.
//!    Current: 1 call site in 1 file
//!    (`drivers/video/fbdev/core/fbcon.c:457`).
//! 2. The object is no longer built: `git grep -n 'font_cursor.o' --
//!    lib/fonts/Makefile` must print nothing (currently line 5 of the
//!    `font-y` assignment).
//! 3. The declaration is gone: `git grep -nw 'font_glyph_cursor' --
//!    '*.h'` must print nothing.
//! 4. The transitional `_rs` name is gone:
//!    `git grep -n 'font_glyph_cursor_rs' -- rust/ lib/` must print
//!    nothing, and the transition-symbol registry entry is removed.
//! 5. Module ABI: if out-of-tree modules still use the symbol, switch the
//!    function to `#[export]` before deleting the C file so the
//!    GPL-only export in ksymtab survives the deletion.
//!
//! Suggested order: migrate the one call site in `fbcon.c` to a safe
//! Rust API, then delete the C file and the `lib/fonts/Makefile` entry,
//! and finally rename the `_rs` entry point.
//!
//! # Divergence from C
//!
//! The three `WARN_ON_ONCE()` calls become `pr_warn_once!()`: the C side
//! emits a full WARN header with a stack trace, the Rust macro prints a
//! one-line message and fires once per callsite the same way. The
//! unsigned arithmetic that wraps in C is spelled out with
//! `wrapping_add` and `wrapping_mul` so the results stay bit-identical;
//! the three `memset()` calls become `core::ptr::write_bytes()`.

use core::ffi::c_uint;

/// The C ABI half of `font_glyph_cursor()`.
///
/// This is the transitional `_rs` entry point: with `CONFIG_RUST=y` the
/// C export in `lib/fonts/font_cursor.c` forwards here; with
/// `CONFIG_RUST=n` the original C implementation stays as the fallback.
/// Do not call it directly; call `font_glyph_cursor()` instead.
///
/// # Safety
///
/// * `out` must point to `height * font_glyph_pitch(width)` writable bytes,
///   where `font_glyph_pitch(width)` is `(width + 7) / 8` in
///   wrapping `u32` arithmetic.
#[no_mangle]
pub unsafe extern "C" fn font_glyph_cursor_rs(
    width: c_uint,
    height: c_uint,
    start: c_uint,
    end: c_uint,
    out: *mut u8,
) {
    // The caller guarantees out points to
    // height * font_glyph_pitch(width) writable bytes. Every write
    // below stays inside that region: the three writes cover
    // start * pitch + (end - start) * pitch + (height - end) * pitch =
    // height * pitch bytes in total after the clamps below, and the
    // arithmetic is the same wrapping u32 arithmetic the C side uses.
    let pitch = width.wrapping_add(8).wrapping_sub(1) / 8;
    let out_end = out.wrapping_add(height.wrapping_mul(pitch) as usize);

    let mut start = start;
    let mut end = end;

    // The pr_warn_once! calls stay outside any unsafe block: the macro
    // carries its own unsafe printk call internally (print.rs), and
    // nesting them under a surrounding unsafe block trips unused_unsafe.
    if start > height {
        crate::pr_warn_once!("font_glyph_cursor: start > height\n");
        start = height;
    }
    if end > height {
        crate::pr_warn_once!("font_glyph_cursor: end > height\n");
        end = height;
    }

    if end < start {
        end = start;
    }

    // SAFETY: the caller guarantees out points to
    // height * font_glyph_pitch(width) writable bytes, and the three
    // write_bytes calls below cover exactly that many bytes in total
    // after the clamps above (start + (end - start) + (height - end)
    // equals height), so every call stays inside the region. The
    // sizes use the same wrapping u32 arithmetic as the C side.
    let out = unsafe {
        // Clear scanlines before the cursor block (C: clear scanlines
        // before cursor block, memset 0x00 of start * pitch bytes).
        let size = start.wrapping_mul(pitch);
        core::ptr::write_bytes(out, 0x00, size as usize);
        let out = out.wrapping_add(size as usize);

        // Set the cursor block (C: set cursor block, memset 0xff of
        // (end - start) * pitch bytes).
        let size = end.wrapping_sub(start).wrapping_mul(pitch);
        core::ptr::write_bytes(out, 0xff, size as usize);
        let out = out.wrapping_add(size as usize);

        // Clear scanlines below the cursor block (C: clear scanlines
        // below cursor block, memset 0x00 of (height - end) * pitch
        // bytes).
        let size = height.wrapping_sub(end).wrapping_mul(pitch);
        core::ptr::write_bytes(out, 0x00, size as usize);
        let out = out.wrapping_add(size as usize);

        out
    };

    if out != out_end {
        crate::pr_warn_once!("font_glyph_cursor: output pointer mismatch\n");
    }
}
