// SPDX-License-Identifier: GPL-2.0

//! Emulated one-byte and two-byte cmpxchg for architectures lacking direct
//! support for those sizes, mirroring `lib/cmpxchg-emu.c`.
//!
//! With `CONFIG_RUST=y` the two entry points below implement the emulation
//! and `kernel::cmpxchg_emu` exposes them to C; `lib/cmpxchg-emu.c` keeps
//! same-name forwarders and the `EXPORT_SYMBOL_GPL()`s.  With
//! `CONFIG_RUST=n` the original C implementation in `lib/cmpxchg-emu.c` is
//! used instead, so a kernel without Rust support still links.
//!
//! The addressed byte or halfword is located by its address offset within the
//! enclosing 4-byte word.  The native-endian `u32::to_ne_bytes()` and
//! `u32::from_ne_bytes()` conversions address exactly the bytes the C
//! `union u8_32` and `union u16_32` overlays do, on every endianness.
//!
//! The argument widths mirror the C: `cmpxchg_u8()` compares `old` at
//! full width and only truncates `new`, exactly like the C's implicit byte
//! conversion, while `cmpxchg_u16()` truncates both, matching the C's
//! explicit `(u16)old` and `(u16)new` casts.
//!
//! # Memory ordering
//!
//! The first read of the word uses `Ordering::Relaxed`, matching
//! `READ_ONCE()`.  The publish step is a
//! `compare_exchange(Ordering::SeqCst, Ordering::SeqCst)`: two full
//! barriers around the compare and swap, on success and on failure alike,
//! matching `cmpxchg()`.  The C implementation relies on that full-barrier
//! contract on weakly ordered architectures, and the Rust emulation provides
//! it without depending on any architecture-specific property.
//!
//! # Divergence from C
//!
//! `instrument_atomic_read_write()` annotates the emulated access for
//! sanitizers; Rust has no equivalent instrumentation, so the two calls are
//! dropped.  The emulation is built for arc, armv6, csky, sh and xtensa,
//! and none of those architectures enables Rust (`HAVE_RUST` requires
//! armv7 or a 64-bit architecture), so a kernel never links the Rust
//! implementation behind the C shell on those architectures and no
//! buildable configuration can observe the annotation difference.  If an
//! architecture ever enables both, the dropped KCSAN annotation must be
//! revisited.  `data_race()` marks the word-level race as intentional for
//! KCSAN; an atomic type documents the same contract in Rust.
//!
//! `WARN_ON_ONCE()` in `cmpxchg_u16()` becomes `pr_warn_once!()`, which
//! fires once per callsite like the C but prints only a message: no caller
//! address, no stack trace, no taint and no `panic_on_warn` handling,
//! mirroring the rcuref lib core.

use core::sync::atomic::{AtomicU32, Ordering};

/// Emulate a one-byte `cmpxchg()` in terms of a 4-byte `cmpxchg()`,
/// mirroring `cmpxchg_emu_u8()` in `lib/cmpxchg-emu.c`.
///
/// Reads the enclosing 4-byte word, compares the addressed byte against the
/// full-width `old` and, when it matches, publishes the truncated `new`
/// into it with a full-barrier 4-byte compare-exchange loop.
///
/// Returns the addressed byte value read from the word when it differs from
/// `old`, and `old` when the exchange succeeded, exactly like the C.
///
/// # Safety
///
/// `p` must point to a byte of readable and writable memory whose enclosing
/// 4-byte aligned word may be accessed concurrently, exactly as
/// `cmpxchg_emu_u8()` requires.  All concurrent accesses to that word must
/// go through 4-byte atomic operations, as in the C contract.
pub unsafe fn cmpxchg_u8(p: *mut u8, old: usize, new: usize) -> usize {
    // SAFETY: masking the low two bits off `p` yields the address of the
    // enclosing 4-byte aligned word, which `AtomicU32::from_ptr()` requires.
    let word = unsafe { AtomicU32::from_ptr((p as usize & !0x3) as *mut u32) };
    let i = (p as usize) & 0x3;

    let mut actual = word.load(Ordering::Relaxed);
    loop {
        let mut bytes = actual.to_ne_bytes();
        if (bytes[i] as usize) != old {
            return bytes[i] as usize;
        }
        bytes[i] = new as u8;
        let desired = u32::from_ne_bytes(bytes);
        // SeqCst gives the full-barrier compare-exchange of the C cmpxchg().
        match word.compare_exchange(actual, desired, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return old,
            Err(current) => actual = current,
        }
    }
}

/// Emulate a two-byte `cmpxchg()` in terms of a 4-byte `cmpxchg()`,
/// mirroring `cmpxchg_emu_u16()` in `lib/cmpxchg-emu.c`.
///
/// Reads the enclosing 4-byte word, compares the addressed halfword against
/// the truncated `old` and, when it matches, publishes the truncated
/// `new` into it with a full-barrier 4-byte compare-exchange loop.  A
/// pointer that is not 2-byte aligned warns once per callsite, like the
/// `WARN_ON_ONCE()` in the C, and the emulation proceeds on the halfword at
/// the rounded-down offset, exactly as the C does.
///
/// Returns the addressed halfword value read from the word when it differs
/// from `old`, and the truncated `old` when the exchange succeeded,
/// exactly like the C.
///
/// # Safety
///
/// `p` must point to readable and writable memory whose enclosing 4-byte
/// aligned word may be accessed concurrently, exactly as
/// `cmpxchg_emu_u16()` requires.  All concurrent accesses to that word must
/// go through 4-byte atomic operations, as in the C contract.
pub unsafe fn cmpxchg_u16(p: *mut u16, old: usize, new: usize) -> usize {
    if (p as usize) & 0x1 != 0 {
        crate::pr_warn_once!("cmpxchg-emu: unaligned 2-byte access");
    }

    // SAFETY: masking the low two bits off `p` yields the address of the
    // enclosing 4-byte aligned word, which `AtomicU32::from_ptr()` requires.
    let word = unsafe { AtomicU32::from_ptr((p as usize & !0x3) as *mut u32) };
    let i = ((p as usize) & 0x2) >> 1;
    let old = old as u16;
    let new = new as u16;

    let mut actual = word.load(Ordering::Relaxed);
    loop {
        let mut bytes = actual.to_ne_bytes();
        let half = u16::from_ne_bytes([bytes[2 * i], bytes[2 * i + 1]]);
        if half != old {
            return half as usize;
        }
        let new_bytes = new.to_ne_bytes();
        bytes[2 * i] = new_bytes[0];
        bytes[2 * i + 1] = new_bytes[1];
        let desired = u32::from_ne_bytes(bytes);
        // SeqCst gives the full-barrier compare-exchange of the C cmpxchg().
        match word.compare_exchange(actual, desired, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return old as usize,
            Err(current) => actual = current,
        }
    }
}
