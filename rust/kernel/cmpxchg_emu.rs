// SPDX-License-Identifier: GPL-2.0

//! C ABI facade for the cmpxchg emulation implemented in
//! `kernel::algo::cmpxchg_emu`.
//!
//! `lib/cmpxchg-emu.c` cannot call the Rust API directly: it goes through
//! these `extern "C"` symbols, and it keeps doing so, because the two
//! exports it carries stay in the C file.  With `CONFIG_RUST=n` the original
//! C implementation in `lib/cmpxchg-emu.c` is used instead, so a kernel
//! without Rust support still links.

use crate::algo::cmpxchg_emu;

/// `cmpxchg_emu_u8()`, C ABI entry point.
///
/// `old` is compared at full width and `new` is truncated to `u8` by
/// the emulation, mirroring the C's conversions exactly.
///
/// # Safety
///
/// `p` must satisfy the safety contract of `cmpxchg_emu::cmpxchg_u8()`,
/// exactly as C's `cmpxchg_emu_u8()` requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cmpxchg_emu_u8_rs(p: *mut u8, old: usize, new: usize) -> usize {
    // SAFETY: `p` is valid per the contract above; the C caller passes the
    // same pointer that `cmpxchg_emu_u8()` would dereference.
    unsafe { cmpxchg_emu::cmpxchg_u8(p, old, new) }
}

/// `cmpxchg_emu_u16()`, C ABI entry point.
///
/// `old` and `new` are truncated to `u16` by the emulation, mirroring
/// the C's explicit casts.
///
/// # Safety
///
/// `p` must satisfy the safety contract of `cmpxchg_emu::cmpxchg_u16()`,
/// exactly as C's `cmpxchg_emu_u16()` requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cmpxchg_emu_u16_rs(p: *mut u16, old: usize, new: usize) -> usize {
    // SAFETY: `p` is valid per the contract above; the C caller passes the
    // same pointer that `cmpxchg_emu_u16()` would dereference.
    unsafe { cmpxchg_emu::cmpxchg_u16(p, old, new) }
}
