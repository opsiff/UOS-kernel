// SPDX-License-Identifier: GPL-2.0

//! Multiprecision integers, the Rust side of the GnuPG MPI library
//! (lib/crypto/mpi/).
//!
//! The six files of the D16 window share this module: each adds one
//! `pub mod` line here and one `_rs` declaration block in
//! include/linux/mpi.h, named after its C source file (mpiutil.rs for
//! mpiutil.c).  The C files keep the ABI and the
//! `EXPORT_SYMBOL_GPL()`s and forward to the `_rs` entry points when
//! CONFIG_RUST=y and CONFIG_MPILIB is built-in, so the runtime path no
//! longer executes the C bodies.  With CONFIG_RUST=n (or
//! CONFIG_MPILIB=m) the original C implementations stay the fallback,
//! so a kernel without Rust support still links.
//!
//! CONFIG_MPILIB is a promptless tristate (lib/Kconfig) that only the
//! selectors CRYPTO_RSA, CRYPTO_DH, ASYMMETRIC_PUBLIC_KEY_SUBTYPE and
//! SIGNATURE can turn on.  It can become m: a tristate selector such
//! as CRYPTO_DH=m propagates the module state.  That state falls back
//! to the C bodies by design: the `= "y"` gate in lib.rs keeps the
//! Rust side to the built-in state, and the C shell switches on
//! IS_BUILTIN() the same way, so a modular MPILIB never references
//! the vmlinux `_rs` symbols.

use core::ffi::c_int;

use crate::bindings;

pub mod mpiutil;

/// Copies the tail of the source limb array, the `leave` path of the
/// two mpi-inline.h loops.
///
/// # Safety
///
/// `dst` and `src` must each point to at least `n` limbs.
fn copy_mpn(dst: *mut bindings::mpi_limb_t, src: *mut bindings::mpi_limb_t, n: c_int) {
    if n <= 0 {
        return;
    }
    // SAFETY: the caller guarantees the `n` limb windows.
    for i in 0..n as usize {
        unsafe {
            *dst.add(i) = *src.add(i);
        }
    }
}

/// mpihelp_add_1 (lib/crypto/mpi/mpi-inline.h): `s2_limb` plus the
/// `s1_size`-limb operand at `s1_ptr`, into `res_ptr`.
///
/// Returns the carry out; the static inline is invisible to bindgen,
/// so the Rust side of the group shares this copy instead of
/// reimplementing the loop per consumer.
///
/// # Safety
///
/// `res_ptr` and `s1_ptr` must each point to `s1_size` limbs;
/// they may alias (the in-place case the C inline supports).
#[inline]
pub unsafe fn mpihelp_add_1(
    res_ptr: *mut bindings::mpi_limb_t,
    s1_ptr: *mut bindings::mpi_limb_t,
    s1_size: c_int,
    s2_limb: bindings::mpi_limb_t,
) -> bindings::mpi_limb_t {
    // SAFETY: `s1_ptr` is readable per the contract.
    let mut x = unsafe { *s1_ptr };
    let s2 = s2_limb.wrapping_add(x);
    // SAFETY: `res_ptr` is writable per the contract.
    unsafe { *res_ptr = s2 };
    let mut s1 = unsafe { s1_ptr.add(1) };
    let mut res = unsafe { res_ptr.add(1) };
    let mut size = s1_size;
    if s2 < x {
        loop {
            size -= 1;
            if size == 0 {
                return 1;
            }
            // SAFETY: `s1` stays inside the readable window.
            x = unsafe { *s1 }.wrapping_add(1);
            // SAFETY: `res` stays inside the writable window.
            unsafe { *res = x };
            s1 = unsafe { s1.add(1) };
            res = unsafe { res.add(1) };
            if x != 0 {
                if res != s1 {
                    // SAFETY: `size - 1` is the remaining tail.
                    copy_mpn(res, s1, size - 1);
                }
                return 0;
            }
        }
    }
    if res != s1 {
        // SAFETY: `size - 1` is the remaining tail.
        copy_mpn(res, s1, size - 1);
    }
    0
}

/// mpihelp_sub_1 (lib/crypto/mpi/mpi-inline.h): `s2_limb` subtracted
/// from the `s1_size`-limb operand at `s1_ptr`, into `res_ptr`.
///
/// Returns the borrow out; the static inline is invisible to bindgen,
/// so the Rust side of the group shares this copy instead of
/// reimplementing the loop per consumer.
///
/// # Safety
///
/// `res_ptr` and `s1_ptr` must each point to `s1_size` limbs;
/// they may alias (the in-place case the C inline supports).
#[inline]
pub unsafe fn mpihelp_sub_1(
    res_ptr: *mut bindings::mpi_limb_t,
    s1_ptr: *mut bindings::mpi_limb_t,
    s1_size: c_int,
    s2_limb: bindings::mpi_limb_t,
) -> bindings::mpi_limb_t {
    // SAFETY: `s1_ptr` is readable per the contract.
    let mut x = unsafe { *s1_ptr };
    let s2 = x.wrapping_sub(s2_limb);
    // SAFETY: `res_ptr` is writable per the contract.
    unsafe { *res_ptr = s2 };
    let mut s1 = unsafe { s1_ptr.add(1) };
    let mut res = unsafe { res_ptr.add(1) };
    let mut size = s1_size;
    if s2 > x {
        loop {
            size -= 1;
            if size == 0 {
                return 1;
            }
            // SAFETY: `s1` stays inside the readable window.
            x = unsafe { *s1 };
            // SAFETY: `res` stays inside the writable window.
            unsafe { *res = x.wrapping_sub(1) };
            s1 = unsafe { s1.add(1) };
            res = unsafe { res.add(1) };
            if x != 0 {
                if res != s1 {
                    // SAFETY: `size - 1` is the remaining tail.
                    copy_mpn(res, s1, size - 1);
                }
                return 0;
            }
        }
    }
    if res != s1 {
        // SAFETY: `size - 1` is the remaining tail.
        copy_mpn(res, s1, size - 1);
    }
    0
}
