// SPDX-License-Identifier: GPL-2.0

//! LZO1X safe decompressor, ported from `lib/lzo/lzo1x_decompress_safe.c`.
//!
//! Counterpart of C's `lzo1x_decompress_safe()`, declared in
//! `include/linux/lzo.h`.
//!
//! # Why the C file keeps the algorithm as fallback
//!
//! `lzo1x_decompress_safe()` is `EXPORT_SYMBOL_GPL` (`lib/lzo/
//! lzo1x_decompress_safe.c`), which is what `rust/exports.c` emits, so Rust
//! could carry the export on its own. What Rust cannot carry is the
//! `CONFIG_RUST=n` build, the `CONFIG_LZO_DECOMPRESS=m` module build and the
//! preboot (`STATIC`) build: ten in-tree call sites in nine `.c` files use
//! this symbol and none of them is gated on `RUST`:
//!
//! ```text
//! crypto/lzo.c                   (1 site)
//! crypto/lzo-rle.c               (1 site)
//! drivers/block/zram/backend_lzo.c    (1 site)
//! drivers/block/zram/backend_lzorle.c (1 site)
//! fs/btrfs/lzo.c                 (2 sites)
//! fs/f2fs/compress.c             (1 site)
//! fs/jffs2/compr_lzo.c           (1 site)
//! fs/squashfs/lzo_wrapper.c      (1 site)
//! lib/decompress_unlzo.c         (1 site, plus the preboot include)
//! ```
//!
//! `lib/lzo/lzo1x_decompress_safe.c` therefore keeps the C ABI and the
//! original implementation under
//! `#if !defined(STATIC) && defined(CONFIG_RUST) && IS_BUILTIN(CONFIG_LZO_DECOMPRESS)`,
//! the two-state shape the other merged lib units use. This is the A2 shape
//! of the project's lib harvest candidates scheme (its section 1), not the
//! permanent C ABI of `lib/sort.c` (whose exports are non-GPL and force a
//! permanent C-side implementation): the lzo export is GPL-only, so the end
//! state is whole-file deletion, not a permanent shim.
//!
//! `CONFIG_LZO_DECOMPRESS` is tristate, so the `_rs` entry point keeps the
//! automatic `EXPORT_SYMBOL_RUST_GPL` from `rust/Makefile`'s `rust_exports`
//! (the zstd/mpi shape), unlike the builtin-only units whose `_rs` halves are
//! excluded from the automatic export list.
//!
//! # Removal path
//!
//! The C implementation can be deleted once every consumer below is
//! migrated. Each criterion is rerunnable on the tree:
//!
//! 1. No real call sites left (comment and doc references excluded):
//!    `git grep -nwF lzo1x_decompress_safe -- '*.c' '*.h'` must show only
//!    `lib/lzo/lzo1x_decompress_safe.c`, `include/linux/lzo.h` and pure
//!    comment mentions. Current: 10 call sites in 9 `.c` files.
//! 2. No consumer includes the header:
//!    `git grep -l 'linux/lzo.h'` must list only `include/linux/lzo.h`
//!    itself.
//! 3. The object is no longer built:
//!    `git grep -n 'lzo_decompress' -- lib/lzo/Makefile` must print nothing
//!    (currently `lib/lzo/Makefile` line 2).
//! 4. The file is gone:
//!    `test ! -e lib/lzo/lzo1x_decompress_safe.c` must succeed.
//! 5. The transitional `_rs` name is gone:
//!    `git grep -n 'lzo1x_decompress_safe_rs' -- rust/ lib/` must print
//!    nothing, and the transition-symbol registry entry is removed.
//! 6. Module ABI: if out-of-tree modules still use the symbol, switch the
//!    function to `#[export]` before deleting the C file so the GPL-only
//!    export in ksymtab survives the deletion.
//!
//! # Divergence from C: word-at-a-time copies
//!
//! The C file special-cases `CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS` with
//! 8-byte-at-a-time copies. This port only implements the byte-at-a-time
//! loops, which are exactly the path the C code itself takes on every target
//! without that config. Both paths write the same bytes: the fast path reads
//! up to 8 bytes ahead of the current write position through the same
//! overlap semantics as the byte loop, so the outputs are byte-identical and
//! only the speed differs.
//!
//! # Divergence from C: pointer underflow
//!
//! The C code forms `m_pos` by subtracting match offsets from `op` and may
//! hold a pointer below the start of the output buffer between the
//! subtraction and the `TEST_LB` bounds check (that arithmetic is what the
//! check is for). Rust forbids forming such pointers with plain `sub`, so
//! this port uses `wrapping_sub()` for those addresses; the result is only
//! ever dereferenced after `TEST_LB` passes.

use core::ffi::c_int;

/// `LZO_E_OK` (`include/linux/lzo.h`).
const LZO_E_OK: c_int = 0;
/// `LZO_E_ERROR` (`include/linux/lzo.h`).
const LZO_E_ERROR: c_int = -1;
/// `LZO_E_INPUT_OVERRUN` (`include/linux/lzo.h`).
const LZO_E_INPUT_OVERRUN: c_int = -4;
/// `LZO_E_OUTPUT_OVERRUN` (`include/linux/lzo.h`).
const LZO_E_OUTPUT_OVERRUN: c_int = -5;
/// `LZO_E_LOOKBEHIND_OVERRUN` (`include/linux/lzo.h`).
const LZO_E_LOOKBEHIND_OVERRUN: c_int = -6;
/// `LZO_E_INPUT_NOT_CONSUMED` (`include/linux/lzo.h`).
const LZO_E_INPUT_NOT_CONSUMED: c_int = -8;

/// `M2_MAX_OFFSET` (`lib/lzo/lzodefs.h`).
const M2_MAX_OFFSET: usize = 0x0800;

/// `MIN_ZERO_RUN_LENGTH` (`lib/lzo/lzodefs.h`).
const MIN_ZERO_RUN_LENGTH: usize = 4;

/// `MAX_255_COUNT` (`lib/lzo/lzo1x_decompress_safe.c`): the maximum number
/// of 255 steps a variable-length count may take without overflowing.
const MAX_255_COUNT: usize = (usize::MAX / 255) - 2;

/// Which C `NEED_*` macro failed: `NEED_IP` (input) or `NEED_OP` (output).
enum Overrun {
    Input,
    Output,
}

/// The walking state of `lzo1x_decompress_safe()`: `ip`, `op` and their
/// `ip_end`/`op_end` bounds.
struct Cursor {
    ip: *const u8,
    op: *mut u8,
    ip_end: *const u8,
    op_end: *mut u8,
}

impl Cursor {
    /// `HAVE_IP(x)` (`lib/lzo/lzo1x_decompress_safe.c`).
    #[inline]
    fn have_ip(&self, x: usize) -> bool {
        // SAFETY: `ip` and `ip_end` are both derived from `src`; see
        // `decompress_safe`.
        (unsafe { self.ip_end.offset_from(self.ip) }) >= x as isize
    }

    /// `HAVE_OP(x)` (`lib/lzo/lzo1x_decompress_safe.c`).
    #[inline]
    fn have_op(&self, x: usize) -> bool {
        // A null `op` is the zero-length output contract violation: C
        // computes `op_end - op == 0` on the same null pointers, which this
        // mirrors without forming a null-derived offset (like `finish()`).
        if self.op.is_null() {
            return x == 0;
        }
        // SAFETY: `op` and `op_end` are both derived from `dst`; see
        // `decompress_safe`.
        (unsafe { self.op_end.offset_from(self.op) }) >= x as isize
    }
}

/// `*out_len = op - out` at every C exit label, then the return code.
///
/// The null `dst` case (a zero-length output buffer) maps to a distance of
/// zero, which is what C computes as `op - out` on the same pointers.
///
/// # Safety
///
/// `op` must be derived from `dst` (or both null).
#[inline]
unsafe fn finish(dst: *mut u8, op: *mut u8, dst_len: *mut usize, code: c_int) -> c_int {
    unsafe {
        *dst_len = if dst.is_null() {
            0
        } else {
            op.offset_from(dst) as usize
        };
    }
    code
}

/// `get_unaligned_le16()` (`include/linux/unaligned.h`).
///
/// # Safety
///
/// `p` must be valid for reads of two bytes.
#[inline]
unsafe fn read_le16(p: *const u8) -> usize {
    u16::from_le(unsafe { core::ptr::read_unaligned(p.cast::<u16>()) }) as usize
}

/// The `copy_literal_run:` label of `lzo1x_decompress_safe()`: copy `t`
/// literal bytes after the C `NEED_OP(t)` and `NEED_IP(t + 3)` checks.
unsafe fn copy_literal_run(c: &mut Cursor, mut t: usize) -> Result<(), Overrun> {
    if !c.have_op(t) {
        return Err(Overrun::Output);
    }
    if !c.have_ip(t + 3) {
        return Err(Overrun::Input);
    }
    while t > 0 {
        unsafe {
            *c.op = *c.ip;
            c.op = c.op.add(1);
            c.ip = c.ip.add(1);
        }
        t -= 1;
    }
    Ok(())
}

/// The `match_next:` label of `lzo1x_decompress_safe()`: store `next` as the
/// new state and copy that many literal bytes after the C
/// `NEED_IP(t + 3)` and `NEED_OP(t)` checks.
unsafe fn match_next(c: &mut Cursor, state: &mut usize, mut t: usize) -> Result<(), Overrun> {
    *state = t;
    if !c.have_ip(t + 3) {
        return Err(Overrun::Input);
    }
    if !c.have_op(t) {
        return Err(Overrun::Output);
    }
    while t > 0 {
        unsafe {
            *c.op = *c.ip;
            c.op = c.op.add(1);
            c.ip = c.ip.add(1);
        }
        t -= 1;
    }
    Ok(())
}

/// C ABI entry point for `lzo1x_decompress_safe()` (`include/linux/lzo.h`).
///
/// Decompresses an LZO1X stream in place of `src` into `dst` and stores the
/// number of bytes written in `*dst_len`. Returns `LZO_E_OK` (0) or a
/// negative `LZO_E_*` error (`include/linux/lzo.h`).
///
/// # Safety
///
/// * `src` must point to `src_len` readable bytes.
/// * `dst` must have room for `*dst_len` bytes; `dst_len` must be valid for
///   reads and writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lzo1x_decompress_safe_rs(
    src: *const u8,
    src_len: usize,
    dst: *mut u8,
    dst_len: *mut usize,
) -> c_int {
    unsafe { decompress_safe(src, src_len, dst, dst_len) }
}

/// The decompression itself; see [`lzo1x_decompress_safe_rs`] for the
/// contract. A literal port of the C byte-at-a-time path; the two
/// divergences are documented in the module docs.
unsafe fn decompress_safe(
    src: *const u8,
    src_len: usize,
    dst: *mut u8,
    dst_len: *mut usize,
) -> c_int {
    let mut c = Cursor {
        ip: src,
        op: dst,
        ip_end: src.wrapping_add(src_len),
        op_end: dst.wrapping_add(unsafe { *dst_len }),
    };

    let mut t: usize;
    let mut next: usize;
    let mut state: usize = 0;
    let mut m_pos: *const u8;
    let bitstream_version: u8;

    if src_len < 3 {
        return unsafe { finish(dst, c.op, dst_len, LZO_E_INPUT_OVERRUN) };
    }

    if src_len >= 5 && unsafe { *c.ip } == 17 {
        bitstream_version = unsafe { *c.ip.add(1) };
        c.ip = unsafe { c.ip.add(2) };
    } else {
        bitstream_version = 0;
    }

    if unsafe { *c.ip } > 17 {
        t = unsafe { *c.ip } as usize - 17;
        c.ip = unsafe { c.ip.add(1) };
        if t < 4 {
            // Match found in the first literal run.
            if let Err(o) = unsafe { match_next(&mut c, &mut state, t) } {
                return unsafe { finish(dst, c.op, dst_len, overrun_code(o)) };
            }
        } else {
            // The first literal run.
            if let Err(o) = unsafe { copy_literal_run(&mut c, t) } {
                return unsafe { finish(dst, c.op, dst_len, overrun_code(o)) };
            }
            state = 4;
        }
    }

    loop {
        t = unsafe { *c.ip } as usize;
        c.ip = unsafe { c.ip.add(1) };

        if t < 16 {
            if state == 0 {
                if t == 0 {
                    // Long literal run: skip the leading zero bytes and add
                    // 255 per zero byte (the MAX_255_COUNT guard bounds it).
                    let ip_last = c.ip;
                    while unsafe { *c.ip } == 0 {
                        c.ip = unsafe { c.ip.add(1) };
                        if !c.have_ip(1) {
                            return unsafe { finish(dst, c.op, dst_len, LZO_E_INPUT_OVERRUN) };
                        }
                    }
                    let mut offset = unsafe { c.ip.offset_from(ip_last) } as usize;
                    if offset > MAX_255_COUNT {
                        return LZO_E_ERROR;
                    }
                    offset = (offset << 8) - offset;
                    t += offset + 15 + unsafe { *c.ip } as usize;
                    c.ip = unsafe { c.ip.add(1) };
                }
                t += 3;
                if let Err(o) = unsafe { copy_literal_run(&mut c, t) } {
                    return unsafe { finish(dst, c.op, dst_len, overrun_code(o)) };
                }
                state = 4;
                continue;
            } else if state != 4 {
                next = t & 3;
                m_pos = c.op.wrapping_sub(1);
                m_pos = m_pos.wrapping_sub(t >> 2);
                m_pos = m_pos.wrapping_sub((unsafe { *c.ip } as usize) << 2);
                c.ip = unsafe { c.ip.add(1) };
                if m_pos.cast_mut() < dst {
                    return unsafe { finish(dst, c.op, dst_len, LZO_E_LOOKBEHIND_OVERRUN) };
                }
                if !c.have_op(2) {
                    return unsafe { finish(dst, c.op, dst_len, LZO_E_OUTPUT_OVERRUN) };
                }
                unsafe {
                    *c.op = *m_pos;
                    *c.op.add(1) = *m_pos.add(1);
                }
                c.op = unsafe { c.op.add(2) };
                if let Err(o) = unsafe { match_next(&mut c, &mut state, next) } {
                    return unsafe { finish(dst, c.op, dst_len, overrun_code(o)) };
                }
                continue;
            } else {
                next = t & 3;
                m_pos = c.op.wrapping_sub(1 + M2_MAX_OFFSET);
                m_pos = m_pos.wrapping_sub(t >> 2);
                m_pos = m_pos.wrapping_sub((unsafe { *c.ip } as usize) << 2);
                c.ip = unsafe { c.ip.add(1) };
                t = 3;
            }
        } else if t >= 64 {
            next = t & 3;
            m_pos = c.op.wrapping_sub(1);
            m_pos = m_pos.wrapping_sub((t >> 2) & 7);
            m_pos = m_pos.wrapping_sub((unsafe { *c.ip } as usize) << 3);
            c.ip = unsafe { c.ip.add(1) };
            t = (t >> 5) - 1 + (3 - 1);
        } else if t >= 32 {
            t = (t & 31) + (3 - 1);
            if t == 2 {
                // Variable-length match offset: count the zero bytes first.
                let ip_last = c.ip;
                while unsafe { *c.ip } == 0 {
                    c.ip = unsafe { c.ip.add(1) };
                    if !c.have_ip(1) {
                        return unsafe { finish(dst, c.op, dst_len, LZO_E_INPUT_OVERRUN) };
                    }
                }
                let mut offset = unsafe { c.ip.offset_from(ip_last) } as usize;
                if offset > MAX_255_COUNT {
                    return LZO_E_ERROR;
                }
                offset = (offset << 8) - offset;
                t += offset + 31 + unsafe { *c.ip } as usize;
                c.ip = unsafe { c.ip.add(1) };
                if !c.have_ip(2) {
                    return unsafe { finish(dst, c.op, dst_len, LZO_E_INPUT_OVERRUN) };
                }
            }
            m_pos = c.op.wrapping_sub(1);
            next = unsafe { read_le16(c.ip) };
            c.ip = unsafe { c.ip.add(2) };
            m_pos = m_pos.wrapping_sub(next >> 2);
            next &= 3;
        } else {
            if !c.have_ip(2) {
                return unsafe { finish(dst, c.op, dst_len, LZO_E_INPUT_OVERRUN) };
            }
            next = unsafe { read_le16(c.ip) };
            if (next & 0xfffc) == 0xfffc && (t & 0xf8) == 0x18 && bitstream_version != 0 {
                // Zero-run match (RLE): emit t zero bytes.
                if !c.have_ip(3) {
                    return unsafe { finish(dst, c.op, dst_len, LZO_E_INPUT_OVERRUN) };
                }
                t = (t & 7) | ((unsafe { *c.ip.add(2) } as usize) << 3);
                t += MIN_ZERO_RUN_LENGTH;
                if !c.have_op(t) {
                    return unsafe { finish(dst, c.op, dst_len, LZO_E_OUTPUT_OVERRUN) };
                }
                unsafe { core::ptr::write_bytes(c.op, 0, t) };
                c.op = unsafe { c.op.add(t) };
                next &= 3;
                c.ip = unsafe { c.ip.add(3) };
                if let Err(o) = unsafe { match_next(&mut c, &mut state, next) } {
                    return unsafe { finish(dst, c.op, dst_len, overrun_code(o)) };
                }
                continue;
            } else {
                m_pos = c.op.wrapping_sub((t & 8) << 11);
                t = (t & 7) + (3 - 1);
                if t == 2 {
                    // Variable-length match offset: count the zero bytes
                    // first, then reread the 16-bit distance.
                    let ip_last = c.ip;
                    while unsafe { *c.ip } == 0 {
                        c.ip = unsafe { c.ip.add(1) };
                        if !c.have_ip(1) {
                            return unsafe { finish(dst, c.op, dst_len, LZO_E_INPUT_OVERRUN) };
                        }
                    }
                    let mut offset = unsafe { c.ip.offset_from(ip_last) } as usize;
                    if offset > MAX_255_COUNT {
                        return LZO_E_ERROR;
                    }
                    offset = (offset << 8) - offset;
                    t += offset + 7 + unsafe { *c.ip } as usize;
                    c.ip = unsafe { c.ip.add(1) };
                    if !c.have_ip(2) {
                        return unsafe { finish(dst, c.op, dst_len, LZO_E_INPUT_OVERRUN) };
                    }
                    next = unsafe { read_le16(c.ip) };
                }
                c.ip = unsafe { c.ip.add(2) };
                m_pos = m_pos.wrapping_sub(next >> 2);
                next &= 3;
                if m_pos.cast_mut() == c.op {
                    // eof_found: the match points at the current output
                    // position, which marks the end of the stream.
                    let code = if t != 3 {
                        LZO_E_ERROR
                    } else if c.ip == c.ip_end {
                        LZO_E_OK
                    } else if c.ip < c.ip_end {
                        LZO_E_INPUT_NOT_CONSUMED
                    } else {
                        LZO_E_INPUT_OVERRUN
                    };
                    return unsafe { finish(dst, c.op, dst_len, code) };
                }
                m_pos = m_pos.wrapping_sub(0x4000);
            }
        }

        // TEST_LB(m_pos)
        if m_pos.cast_mut() < dst {
            return unsafe { finish(dst, c.op, dst_len, LZO_E_LOOKBEHIND_OVERRUN) };
        }

        // Match copy, byte at a time (the generic C path).
        if !c.have_op(t) {
            return unsafe { finish(dst, c.op, dst_len, LZO_E_OUTPUT_OVERRUN) };
        }
        unsafe {
            *c.op = *m_pos;
            *c.op.add(1) = *m_pos.add(1);
        }
        let oe = unsafe { c.op.add(t) };
        let mut o = unsafe { c.op.add(2) };
        let mut m = unsafe { m_pos.add(2) };
        while o < oe {
            unsafe { *o = *m };
            o = unsafe { o.add(1) };
            m = unsafe { m.add(1) };
        }
        c.op = oe;

        if let Err(o) = unsafe { match_next(&mut c, &mut state, next) } {
            return unsafe { finish(dst, c.op, dst_len, overrun_code(o)) };
        }
    }
}

/// Maps the C `NEED_IP`/`NEED_OP` failure to the LZO error code.
#[inline]
fn overrun_code(o: Overrun) -> c_int {
    match o {
        Overrun::Input => LZO_E_INPUT_OVERRUN,
        Overrun::Output => LZO_E_OUTPUT_OVERRUN,
    }
}
