// SPDX-License-Identifier: GPL-2.0

//! Software 842 decompressor, ported from `lib/842/842_decompress.c`.
//!
//! Counterpart of C's `sw842_decompress()`, declared in
//! `include/linux/sw842.h`. The compressor half (`lib/842/842_compress.c`)
//! is replaced by the sibling D18 branch, which carries its own module file
//! `rust/kernel/sw842_compress.rs`, so this file carries only the
//! decompressor half, in a `cfg`-gated submodule mirroring the merged D17
//! lzo shape.
//!
//! # Why the C file keeps the algorithm as fallback
//!
//! `sw842_decompress()` is `EXPORT_SYMBOL_GPL` (`lib/842/842_decompress.c`),
//! which is what `rust/exports.c` emits, so Rust could carry the export on its
//! own. What Rust cannot carry is the `CONFIG_RUST=n` build and the
//! `CONFIG_842_DECOMPRESS=m` module build: four in-tree call sites in four
//! `.c` files use this symbol and none of them is gated on `RUST`:
//!
//! ```text
//! crypto/842.c                        (1 site, scomp, may be =m)
//! drivers/block/zram/backend_842.c    (1 site)
//! drivers/crypto/nx/nx-842.c          (1 site, powerpc)
//! lib/tests/842_decompress_kunit.c    (1 site, KUnit)
//! ```
//!
//! `lib/842/842_decompress.c` therefore keeps the C ABI, the original
//! implementation and the debugfs counters, and with `CONFIG_RUST=y` and
//! `CONFIG_842_DECOMPRESS` built-in it forwards to `sw842_decompress_rs()`
//! below; the original C implementation under the `#else` stays the fallback,
//! so a kernel without Rust support still links. This is the A2 shape of the
//! project's lib harvest candidates scheme (its section 1): the export is
//! GPL-only, so the end state is whole-file deletion, not a permanent shim.
//! # Removal path (executable checklist, the lzo.rs/base64.rs shape)
//!
//! The export is GPL-only and the four consumers above are not gated on
//! `RUST`, so the C file can be deleted only once the `CONFIG_RUST=n` and
//! `CONFIG_842_DECOMPRESS=m` fallbacks are gone by policy:
//!
//! 1. Switch `#[unsafe(no_mangle)]` on `sw842_decompress_rs` to
//!    `#[export]` and rename it back to `sw842_decompress`, so the
//!    GPL-only ksymtab entry survives the deletion of the C export.
//! 2. `grep -rn sw842_decompress --include='*.c' --include='*.h'` outside
//!    this module must only show the `include/linux/sw842.h` declaration
//!    and no call sites.
//! 3. `grep -c sw842_decompress lib/842/Makefile` must be 0 (the
//!    `842_decompress.o` line goes away with the file).
//! 4. Delete `lib/842/842_decompress.c` (and `lib/842/842_debugfs.h` once
//!    the compressor half follows) and the `sw842_decompress_rs` entry from
//!    `rust-core-plans/transition-symbols.md`.
//!
//! `CONFIG_842_DECOMPRESS` is tristate, so `sw842_decompress_rs` keeps the
//! automatic `EXPORT_SYMBOL_RUST_GPL` from `rust/Makefile`'s `rust_exports`
//! (the zstd/mpi shape): `crypto/842.ko` may be a module and links against
//! the builtin `sw842_decompress` shell's own `EXPORT_SYMBOL_GPL`, while
//! the retained automatic `_rs` export keeps the tristate shape's symbol
//! surface identical to the merged lzo precedent.
//!
//! # Debugfs counters bridge
//!
//! The module parameter `sw842_template_counts` and the debugfs counters live
//! in the C file (`lib/842/842_debugfs.h` statics, registered by the C-side
//! `module_init`). With `CONFIG_RUST=y` the Rust body fetches the parameter
//! once per call and bumps the C-side atomics through the six
//! `sw842_decompress_*` helpers the shell defines under the same `#if`, so
//! the debugfs observability counts the same templates in both states.
//!
//! # Divergence from C
//!
//! - `__do_index()`'s `WARN(1, ...)` for sizes other than 2/4/8 is dropped:
//!   `do_index()` only ever dispatches those three, so the warning is
//!   unreachable in C too (the `match` below is the same guard).
//! - Pointer distances (`p->out - p->ostart` and the repeat guard) use
//!   `usize` wrapping arithmetic instead of `offset_from` so a null output
//!   cursor cannot form a null-derived offset (the lzo
//!   `1c0f7e2ffbec4` lesson); the distances are only ever used as integers.
//! - The CRC validation calls `crate::algo::crc32table::crc32_be_base()`,
//!   the same base function the merged crc32 unit's C-ABI facade
//!   `crc32_be_rs()` wraps, so both states compute the identical CRC-32.
//! - `pr_debug()` lines keep the C wording modulo zero-padding of the
//!   hex arguments (dynamic-debug gated in both languages, not part of the
//!   compressed-format contract).

#[cfg(CONFIG_842_DECOMPRESS = "y")]
pub mod decompress {

    //! Software 842 decompressor, ported from `lib/842/842_decompress.c`.
    //!
    //! The C ABI facade for `lib/842/842_decompress.c`: with
    //! `CONFIG_RUST=y` and `CONFIG_842_DECOMPRESS` built-in the C file
    //! forwards to `sw842_decompress_rs()`; with `CONFIG_RUST=n` or the
    //! module build the original C implementation under the `#else` is used
    //! instead. This is a byte-for-byte port of `sw842_decompress()`
    //! (`lib/842/842_decompress.c:337`), including the CRC-32 validation of
    //! the uncompressed stream and the big-endian unaligned bit reader; the
    //! differential harness in `.work/tmp/842_decompress-smoke/` proves it
    //! (see the review reports).

    use crate::algo::crc32table::crc32_be_base;
    use core::ffi::{c_int, c_uint};

    /// `-EINVAL` (`include/uapi/asm-generic/errno-base.h`).
    const EINVAL: c_int = -22;
    /// `-ENOSPC` (`include/uapi/asm-generic/errno-base.h`).
    const ENOSPC: c_int = -28;
    /// `-EOVERFLOW` (`include/uapi/asm-generic/errno.h`).
    const EOVERFLOW: c_int = -75;

    // Special templates (lib/842/842_decompress.c, "special templates").
    /// `OP_REPEAT`.
    const OP_REPEAT: u64 = 0x1B;
    /// `OP_ZEROS`.
    const OP_ZEROS: u64 = 0x1C;
    /// `OP_END`.
    const OP_END: u64 = 0x1E;
    /// `OP_SHORT_DATA`, the software-only template.
    const OP_SHORT_DATA: u64 = 0x1D;

    // Bit widths (lib/842/842_decompress.c, "additional bits").
    /// `OP_BITS`.
    const OP_BITS: u8 = 5;
    /// `REPEAT_BITS`.
    const REPEAT_BITS: u8 = 6;
    /// `SHORT_DATA_BITS`.
    const SHORT_DATA_BITS: u8 = 3;
    /// `I2_BITS`.
    const I2_BITS: u8 = 8;
    /// `I4_BITS`.
    const I4_BITS: u8 = 9;
    /// `I8_BITS`.
    const I8_BITS: u8 = 8;
    /// `CRC_BITS`.
    const CRC_BITS: u8 = 32;

    /// `SHORT_DATA_BITS_MAX`.
    const SHORT_DATA_BITS_MAX: u64 = 0x7;

    // Action encoding (lib/842/842_decompress.c, "arbitrary values").
    /// `OP_ACTION`.
    const OP_ACTION: u8 = 0x70;
    /// `OP_ACTION_INDEX`.
    const OP_ACTION_INDEX: u8 = 0x10;
    /// `OP_ACTION_DATA`.
    const OP_ACTION_DATA: u8 = 0x20;
    /// `OP_ACTION_NOOP`.
    const OP_ACTION_NOOP: u8 = 0x40;
    /// `OP_AMOUNT`.
    const OP_AMOUNT: u8 = 0x0f;
    /// `OP_AMOUNT_0`.
    const OP_AMOUNT_0: u8 = 0x00;
    /// `OP_AMOUNT_2`.
    const OP_AMOUNT_2: u8 = 0x02;
    /// `OP_AMOUNT_4`.
    const OP_AMOUNT_4: u8 = 0x04;
    /// `OP_AMOUNT_8`.
    const OP_AMOUNT_8: u8 = 0x08;

    /// `D2`: a 2-byte data action.
    const D2: u8 = OP_ACTION_DATA | OP_AMOUNT_2;
    /// `D4`: a 4-byte data action.
    const D4: u8 = OP_ACTION_DATA | OP_AMOUNT_4;
    /// `D8`: an 8-byte data action.
    const D8: u8 = OP_ACTION_DATA | OP_AMOUNT_8;
    /// `I2`: a 2-byte index action.
    const I2: u8 = OP_ACTION_INDEX | OP_AMOUNT_2;
    /// `I4`: a 4-byte index action.
    const I4: u8 = OP_ACTION_INDEX | OP_AMOUNT_4;
    /// `I8`: an 8-byte index action.
    const I8: u8 = OP_ACTION_INDEX | OP_AMOUNT_8;
    /// `N0`: a noop action (no argument bits in the stream).
    const N0: u8 = OP_ACTION_NOOP | OP_AMOUNT_0;

    /// `OPS_MAX`: the max of the regular templates.
    const OPS_MAX: u64 = 0x1a;

    // Rolling fifo sizes (lib/842/842_decompress.c).
    /// `I2_FIFO_SIZE`.
    const I2_FIFO_SIZE: u64 = 2 * (1 << I2_BITS);
    /// `I4_FIFO_SIZE`.
    const I4_FIFO_SIZE: u64 = 4 * (1 << I4_BITS);
    /// `I8_FIFO_SIZE`.
    const I8_FIFO_SIZE: u64 = 8 * (1 << I8_BITS);

    /// The `decomp_ops` action table (`lib/842/842_decompress.c`), one row
    /// of up to four actions per template code.
    static DECOMP_OPS: [[u8; 4]; 26] = [
        [D8, N0, N0, N0],
        [D4, D2, I2, N0],
        [D4, I2, D2, N0],
        [D4, I2, I2, N0],
        [D4, I4, N0, N0],
        [D2, I2, D4, N0],
        [D2, I2, D2, I2],
        [D2, I2, I2, D2],
        [D2, I2, I2, I2],
        [D2, I2, I4, N0],
        [I2, D2, D4, N0],
        [I2, D4, I2, N0],
        [I2, D2, I2, D2],
        [I2, D2, I2, I2],
        [I2, D2, I4, N0],
        [I2, I2, D4, N0],
        [I2, I2, D2, I2],
        [I2, I2, I2, D2],
        [I2, I2, I2, I2],
        [I2, I2, I4, N0],
        [I4, D4, N0, N0],
        [I4, D2, I2, N0],
        [I4, I2, D2, N0],
        [I4, I2, I2, N0],
        [I4, I4, N0, N0],
        [I8, N0, N0, N0],
    ];

    // The C-side debugfs counter bridge (lib/842/842_decompress.c, the
    // CONFIG_RUST && IS_BUILTIN branch). The atomics and the debugfs files
    // stay in the C module; these helpers bump them.
    unsafe extern "C" {
        /// `sw842_decompress_counts_enabled()`: the module parameter
        /// `sw842_template_counts`.
        fn sw842_decompress_counts_enabled() -> bool;
        /// `atomic_inc(&template_count[op])` on the C-side counters.
        fn sw842_decompress_template_count(op: c_int);
        /// `atomic_inc(&template_repeat_count)`.
        fn sw842_decompress_repeat_count();
        /// `atomic_inc(&template_zeros_count)`.
        fn sw842_decompress_zeros_count();
        /// `atomic_inc(&template_short_data_count)`.
        fn sw842_decompress_short_data_count();
        /// `atomic_inc(&template_end_count)`.
        fn sw842_decompress_end_count();
    }

    /// `struct sw842_param` (`lib/842/842_decompress.c`).
    struct Param {
        /// `p->in`: the current read position.
        in_: *const u8,
        /// `p->bit`: the bit offset (0..7) within `*in`.
        bit: u8,
        /// `p->ilen`: the remaining input length in bytes.
        ilen: u64,
        /// `p->out`: the current write position.
        out: *mut u8,
        /// `p->ostart`: the output buffer start.
        ostart: *mut u8,
        /// `p->olen`: the remaining output capacity in bytes.
        olen: u64,
    }

    impl Param {
        /// `beN_to_cpu(d, s)` (`lib/842/842_decompress.c`): a big-endian
        /// unaligned 2/4/8-byte load.
        ///
        /// # Safety
        ///
        /// `d` must point at `s` readable bytes.
        unsafe fn be_n_to_cpu(d: *const u8, s: u8) -> u64 {
            match s {
                2 => u16::from_be_bytes(unsafe { *(d as *const [u8; 2]) }) as u64,
                4 => u32::from_be_bytes(unsafe { *(d as *const [u8; 4]) }) as u64,
                8 => u64::from_be_bytes(unsafe { *(d as *const [u8; 8]) }),
                _ => 0,
            }
        }

        /// `__split_next_bits()` (`lib/842/842_decompress.c`): read `n`
        /// bits as two halves when the read would cross the 64-bit boundary
        /// or the end of the input buffer.
        fn split_next_bits(&mut self, n: u8, s: u8) -> Result<u64, c_int> {
            if n <= s {
                crate::pr_debug!(
                    "split_next_bits invalid n {} s {}
",
                    n,
                    s
                );
                return Err(EINVAL);
            }

            let tmp = self.next_bits(n - s)?;
            let d = self.next_bits(s)?;

            Ok(d | (tmp << s))
        }

        /// `next_bits()` (`lib/842/842_decompress.c`): read the next
        /// `n` bits from the input as a big-endian bit stream.
        fn next_bits(&mut self, n: u8) -> Result<u64, c_int> {
            let b = self.bit;
            let bits = b + n;

            if n > 64 {
                crate::pr_debug!(
                    "next_bits invalid n {}
",
                    n
                );
                return Err(EINVAL);
            }

            // Split this up if reading > 8 bytes, or if we're at the end of
            // the input buffer and would read past the end (the C comment).
            if bits > 64 {
                return self.split_next_bits(n, 32);
            } else if self.ilen < 8 && bits > 32 && bits <= 56 {
                return self.split_next_bits(n, 16);
            } else if self.ilen < 4 && bits > 16 && bits <= 24 {
                return self.split_next_bits(n, 8);
            }

            if ((bits as u64 + 7) / 8) > self.ilen {
                return Err(EOVERFLOW);
            }

            // SAFETY: the DIV_ROUND_UP(bits, 8) <= ilen check above bounds
            // every load below to the caller's input buffer.
            let d = unsafe {
                if bits <= 8 {
                    (*self.in_ >> (8 - bits)) as u64
                } else if bits <= 16 {
                    (u16::from_be_bytes(*(self.in_ as *const [u8; 2])) >> (16 - bits)) as u64
                } else if bits <= 32 {
                    (u32::from_be_bytes(*(self.in_ as *const [u8; 4])) >> (32 - bits)) as u64
                } else {
                    u64::from_be_bytes(*(self.in_ as *const [u8; 8])) >> (64 - bits)
                }
            };

            let mask = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
            let d = d & mask;

            self.bit += n;
            if self.bit > 7 {
                let adv = self.bit / 8;
                // SAFETY: the load above read at most DIV_ROUND_UP(bits, 8)
                // bytes starting at in_, and adv <= that bound, so in_ + adv
                // stays inside the input buffer; later reads are re-checked
                // against ilen.
                self.in_ = unsafe { self.in_.add(adv as usize) };
                self.ilen -= adv as u64;
                self.bit %= 8;
            }

            Ok(d)
        }

        /// `do_data()` (`lib/842/842_decompress.c`): append `n` bytes
        /// of literal data from the stream.
        fn do_data(&mut self, n: u8) -> Result<(), c_int> {
            if n as u64 > self.olen {
                return Err(ENOSPC);
            }

            let v = self.next_bits(n * 8)?;

            // SAFETY: n <= olen bounds the write below to the caller's
            // output buffer.
            unsafe {
                match n {
                    2 => *(self.out as *mut [u8; 2]) = (v as u16).to_be_bytes(),
                    4 => *(self.out as *mut [u8; 4]) = (v as u32).to_be_bytes(),
                    8 => *(self.out as *mut [u8; 8]) = v.to_be_bytes(),
                    _ => return Err(EINVAL),
                }
                self.out = self.out.add(n as usize);
            }
            self.olen -= n as u64;

            Ok(())
        }

        /// `__do_index()` (`lib/842/842_decompress.c`): copy `size`
        /// bytes from the rolling fifo at `offset` to the output.
        fn do_index_inner(&mut self, size: u8, bits: u8, fsize: u64) -> Result<(), c_int> {
            if size as u64 > self.olen {
                return Err(ENOSPC);
            }

            let index = self.next_bits(bits)?;
            let mut offset = index * size as u64;
            // The C `round_down(p->out - p->ostart, 8)`: a byte distance, so
            // integer wrapping arithmetic instead of offset_from (the lzo
            // null-cursor lesson).
            let total = (self.out as usize).wrapping_sub(self.ostart as usize) as u64 & !7u64;

            // A ring buffer of fsize is used; correct the offset.
            if total > fsize {
                // This is where the current fifo is.
                let mut section = total & !(fsize - 1);
                // The current pos in the fifo.
                let pos = total - section;

                // If the offset is past/at the pos, we need to go back to
                // the last fifo section.
                if offset >= pos {
                    section -= fsize;
                }

                offset += section;
            }

            if offset + size as u64 > total {
                crate::pr_debug!(
                    "index{:x} {:x} points past end {:x}
",
                    size,
                    offset,
                    total
                );
                return Err(EINVAL);
            }

            // The C `WARN(1, "__do_index invalid size")` is unreachable here:
            // do_index() only dispatches 2/4/8 (see the module docs).
            crate::pr_debug!(
                "index{:x} to {:x} off {:x} adjoff {:x} tot {:x} data {:x}
",
                size,
                index,
                index * size as u64,
                offset,
                total,
                // SAFETY: offset + size <= total bounds this read to the
                // already-written output prefix.
                unsafe { Self::be_n_to_cpu(self.ostart.add(offset as usize), size) }
            );

            // SAFETY: offset + size <= total <= out - ostart, so the source
            // range ends at or before the write cursor: both ranges lie in
            // the caller's output buffer and do not overlap.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.ostart.add(offset as usize),
                    self.out,
                    size as usize,
                );
                self.out = self.out.add(size as usize);
            }
            self.olen -= size as u64;

            Ok(())
        }

        /// `do_index()` (`lib/842/842_decompress.c`).
        fn do_index(&mut self, n: u8) -> Result<(), c_int> {
            match n {
                2 => self.do_index_inner(2, I2_BITS, I2_FIFO_SIZE),
                4 => self.do_index_inner(4, I4_BITS, I4_FIFO_SIZE),
                8 => self.do_index_inner(8, I8_BITS, I8_FIFO_SIZE),
                _ => Err(EINVAL),
            }
        }

        /// `do_op()` (`lib/842/842_decompress.c`): run one template's
        /// action row from `DECOMP_OPS`.
        fn do_op(&mut self, o: u8, counts: bool) -> Result<(), c_int> {
            if o as u64 >= OPS_MAX {
                return Err(EINVAL);
            }

            for i in 0..4 {
                let op = DECOMP_OPS[o as usize][i];

                crate::pr_debug!(
                    "op is {:x}
",
                    op
                );

                match op & OP_ACTION {
                    OP_ACTION_DATA => self.do_data(op & OP_AMOUNT)?,
                    OP_ACTION_INDEX => self.do_index(op & OP_AMOUNT)?,
                    OP_ACTION_NOOP => {}
                    _ => {
                        crate::pr_err!(
                            "Internal error, invalid op {:x}
",
                            op
                        );
                        return Err(EINVAL);
                    }
                }
            }

            if counts {
                // SAFETY: the helper bumps template_count[o] on the C side;
                // o < OPS_MAX bounds the index there.
                unsafe { sw842_decompress_template_count(o as c_int) };
            }

            Ok(())
        }
    }

    /// The C `sw842_decompress()` body (`lib/842/842_decompress.c`).
    ///
    /// # Safety
    ///
    /// `in` must have `ilen` readable bytes, `out` must have `*olen`
    /// writable bytes and `olen` must be a writable pointer; the same
    /// contract as the C `sw842_decompress()` (`include/linux/sw842.h`).
    unsafe fn decompress(in_: *const u8, ilen: u64, out: *mut u8, olen: *mut c_uint) -> c_int {
        // SAFETY: *olen is readable and writable per the contract above.
        let capacity = unsafe { (*olen) as u64 };
        // SAFETY: C zeroes *olen before the first possible failure return,
        // so an error never leaves a stale length behind.
        unsafe { *olen = 0 };

        let mut p = Param {
            in_,
            bit: 0,
            ilen,
            out,
            ostart: out,
            olen: capacity,
        };

        let total = p.olen;
        // SAFETY: the helper reads the C-side module parameter; the C shell
        // defines it in both the RUST=y and RUST=n halves of the module.
        let counts = unsafe { sw842_decompress_counts_enabled() };

        loop {
            let op = match p.next_bits(OP_BITS) {
                Ok(v) => v,
                Err(e) => return e,
            };

            crate::pr_debug!(
                "template is {:x}
",
                op
            );

            match op {
                OP_REPEAT => {
                    let mut rep = match p.next_bits(REPEAT_BITS) {
                        Ok(v) => v,
                        Err(e) => return e,
                    };

                    // c08b61f9444aa ("require a complete history block for
                    // repeat templates"): no complete previous block.
                    if (p.out as usize).wrapping_sub(p.ostart as usize) < 8 {
                        return EINVAL;
                    }

                    // Copy rep + 1.
                    rep += 1;
                    if rep * 8 > p.olen {
                        return ENOSPC;
                    }

                    while rep > 0 {
                        rep -= 1;
                        // SAFETY: the history check above puts out - 8 at or
                        // after ostart, and rep * 8 <= olen bounds the write
                        // side, so both ranges lie in the caller's buffer and
                        // [out-8, out) and [out, out+8) do not overlap.
                        unsafe {
                            core::ptr::copy_nonoverlapping(p.out.sub(8), p.out, 8);
                            p.out = p.out.add(8);
                        }
                        p.olen -= 8;
                    }

                    if counts {
                        // SAFETY: the helper bumps the C-side counter.
                        unsafe { sw842_decompress_repeat_count() };
                    }
                }
                OP_ZEROS => {
                    if 8 > p.olen {
                        return ENOSPC;
                    }

                    // SAFETY: 8 <= olen bounds the write.
                    unsafe {
                        core::ptr::write_bytes(p.out, 0, 8);
                        p.out = p.out.add(8);
                    }
                    p.olen -= 8;

                    if counts {
                        // SAFETY: the helper bumps the C-side counter.
                        unsafe { sw842_decompress_zeros_count() };
                    }
                }
                OP_SHORT_DATA => {
                    let mut bytes = match p.next_bits(SHORT_DATA_BITS) {
                        Ok(v) => v,
                        Err(e) => return e,
                    };

                    if bytes == 0 || bytes > SHORT_DATA_BITS_MAX {
                        return EINVAL;
                    }
                    // cbf2491cf6622 ("reject output overflows from index and
                    // short data").
                    if bytes > p.olen {
                        return ENOSPC;
                    }

                    while bytes > 0 {
                        bytes -= 1;
                        let tmp = match p.next_bits(8) {
                            Ok(v) => v,
                            Err(e) => return e,
                        };
                        // SAFETY: the bytes <= olen check above bounds the
                        // writes of the whole loop.
                        unsafe {
                            *p.out = tmp as u8;
                            p.out = p.out.add(1);
                        }
                        p.olen -= 1;
                    }

                    if counts {
                        // SAFETY: the helper bumps the C-side counter.
                        unsafe { sw842_decompress_short_data_count() };
                    }
                }
                OP_END => {
                    if counts {
                        // SAFETY: the helper bumps the C-side counter.
                        unsafe { sw842_decompress_end_count() };
                    }
                }
                // Use template.
                _ => {
                    if let Err(e) = p.do_op(op as u8, counts) {
                        return e;
                    }
                }
            }

            if op == OP_END {
                break;
            }
        }

        // crc(0:31) is saved in the compressed data starting with the next
        // bit after the End of stream template.
        let crc = match p.next_bits(CRC_BITS) {
            Ok(v) => v,
            Err(e) => return e,
        };

        let written = total - p.olen;
        // SAFETY: out..out+written is the written prefix of the caller's
        // output buffer; written == 0 skips the load (crc32_be_base(_, &[]) is
        // the identity, which C computes on the same empty range).
        let computed = if written == 0 {
            0
        } else {
            // SAFETY: written > 0 here, so out is non-null and the range is
            // within the caller's buffer.
            crc32_be_base(0, unsafe {
                core::slice::from_raw_parts(out, written as usize)
            }) as u64
        };

        // Validate CRC saved in the compressed data.
        if crc != computed {
            crate::pr_debug!(
                "CRC mismatch for decompression
"
            );
            return EINVAL;
        }

        if written > u32::MAX as u64 {
            return ENOSPC;
        }

        // SAFETY: *olen is writable per the contract.
        unsafe { *olen = written as c_uint };

        0
    }

    /// `sw842_decompress()` (`include/linux/sw842.h`), the transitional
    /// `_rs` entry point the C shell forwards to with `CONFIG_RUST=y` and
    /// `CONFIG_842_DECOMPRESS` built-in.
    ///
    /// # Safety
    ///
    /// `in` must have `ilen` readable bytes, `out` must have `*olen`
    /// writable bytes and `olen` must be a writable pointer; the same
    /// contract as the C `sw842_decompress()`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sw842_decompress_rs(
        in_: *const u8,
        ilen: c_uint,
        out: *mut u8,
        olen: *mut c_uint,
    ) -> c_int {
        // SAFETY: the contract above is the callee's half of the C ABI.
        unsafe { decompress(in_, ilen as u64, out, olen) }
    }
}
