// SPDX-License-Identifier: GPL-2.0

//! Multiprecision integers, the Rust side of the GnuPG MPI library
//! (lib/crypto/mpi/).
//!
//! The seven files of the D16 and D17 windows share this module: each
//! adds one `pub mod` line here and one `_rs` declaration block in
//! include/linux/mpi.h, named after its C source file (mpiutil.rs for
//! mpiutil.c).  The C files keep the ABI and the
//! `EXPORT_SYMBOL_GPL()`s and forward to the `_rs` entry points when
//! CONFIG_RUST=y and CONFIG_MPILIB is built-in, so the runtime path no
//! longer executes the C bodies.  With CONFIG_RUST=n (or
//! CONFIG_MPILIB=m) the original C implementations stay the fallback,
//! so a kernel without Rust support still links.
//!
//! CONFIG_MPILIB is a promptless tristate (lib/Kconfig) that only the
//! selectors CRYPTO_RSA, CRYPTO_DH, ASYMMETRIC_PUBLIC_KEY_SUBTYPE,
//! SIGNATURE and CRYPTO_DEV_VIRTIO can turn on.  It can become m: a
//! tristate selector such
//! as CRYPTO_DH=m propagates the module state.  That state falls back
//! to the C bodies by design: the `= "y"` gate in lib.rs keeps the
//! Rust side to the built-in state, and the C shell switches on
//! IS_BUILTIN() the same way, so a modular MPILIB never references
//! the vmlinux `_rs` symbols.  A third gate covers the bridge side:
//! rust/helpers/helpers.c wraps its #include "mpi.c" in
//! IS_BUILTIN(CONFIG_MPILIB), so a modular MPILIB cannot link the
//! helper objects either.

use core::ffi::{c_int, c_uint};

use crate::bindings;

pub mod mpi_add;
pub mod mpi_bit;
pub mod mpi_cmp;
pub mod mpi_mul;
pub mod mpi_pow;
pub mod mpi_sub_ui;
pub mod mpicoder;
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
/// they may alias (the in-place case the C inline supports).  `s1_size`
/// must be at least 1: the first limb is read before the size is checked.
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
/// they may alias (the in-place case the C inline supports).  `s1_size`
/// must be at least 1: the first limb is read before the size is checked.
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

/// mpihelp_add_n (lib/crypto/mpi/generic_mpih-add1.c): `s1_ptr` plus
/// `s2_ptr`, `size` limbs each, into `res_ptr`.
///
/// Returns the carry out; the C object stays the provider for the
/// still-C files, and the Rust side of the group shares this copy so
/// the consumers do not reimplement the loop per file.
///
/// # Safety
///
/// `res_ptr`, `s1_ptr` and `s2_ptr` must each point to
/// `size` limbs, and `size` must be at least 1 (the loop is a
/// do-while over the negative counter).
#[inline]
pub unsafe fn mpihelp_add_n(
    res_ptr: *mut bindings::mpi_limb_t,
    s1_ptr: *mut bindings::mpi_limb_t,
    s2_ptr: *mut bindings::mpi_limb_t,
    size: c_int,
) -> bindings::mpi_limb_t {
    let mut j = -size;
    // SAFETY: the C offsets the base pointers by `-j` so the
    // negative counter indexes them; `size` is non-negative per
    // the contract, so the offsets stay inside the arrays.
    let s1 = unsafe { s1_ptr.offset(-(j as isize)) };
    let s2 = unsafe { s2_ptr.offset(-(j as isize)) };
    let res = unsafe { res_ptr.offset(-(j as isize)) };
    let mut cy: bindings::mpi_limb_t = 0;
    loop {
        // SAFETY: `j` runs from -size to -1 inside the body.
        let mut y = unsafe { *s2.offset(j as isize) };
        let x = unsafe { *s1.offset(j as isize) };
        y = y.wrapping_add(cy);
        cy = (y < cy) as bindings::mpi_limb_t;
        y = y.wrapping_add(x);
        cy = cy.wrapping_add((y < x) as bindings::mpi_limb_t);
        // SAFETY: same window as the reads.
        unsafe { *res.offset(j as isize) = y };
        j += 1;
        if j == 0 {
            break;
        }
    }
    cy
}

/// mpihelp_sub_n (lib/crypto/mpi/generic_mpih-sub1.c): `s2_ptr`
/// subtracted from `s1_ptr`, `size` limbs each, into
/// `res_ptr`.
///
/// Returns the borrow out; the C object stays the provider for the
/// still-C files, and the Rust side of the group shares this copy so
/// the consumers do not reimplement the loop per file.
///
/// # Safety
///
/// `res_ptr`, `s1_ptr` and `s2_ptr` must each point to
/// `size` limbs, and `size` must be at least 1 (the loop is a
/// do-while over the negative counter).
#[inline]
pub unsafe fn mpihelp_sub_n(
    res_ptr: *mut bindings::mpi_limb_t,
    s1_ptr: *mut bindings::mpi_limb_t,
    s2_ptr: *mut bindings::mpi_limb_t,
    size: c_int,
) -> bindings::mpi_limb_t {
    let mut j = -size;
    // SAFETY: same base offset reasoning as mpihelp_add_n.
    let s1 = unsafe { s1_ptr.offset(-(j as isize)) };
    let s2 = unsafe { s2_ptr.offset(-(j as isize)) };
    let res = unsafe { res_ptr.offset(-(j as isize)) };
    let mut cy: bindings::mpi_limb_t = 0;
    loop {
        // SAFETY: `j` runs from -size to -1 inside the body.
        let mut y = unsafe { *s2.offset(j as isize) };
        let x = unsafe { *s1.offset(j as isize) };
        y = y.wrapping_add(cy);
        cy = (y < cy) as bindings::mpi_limb_t;
        y = x.wrapping_sub(y);
        cy = cy.wrapping_add((y > x) as bindings::mpi_limb_t);
        // SAFETY: same window as the reads.
        unsafe { *res.offset(j as isize) = y };
        j += 1;
        if j == 0 {
            break;
        }
    }
    cy
}

/// mpihelp_add (lib/crypto/mpi/mpi-inline.h): the `s2_size`-limb
/// operand at `s2_ptr` plus the `s1_size`-limb operand at
/// `s1_ptr`, into `res_ptr`.
///
/// Returns the carry out.  The static inline is invisible to bindgen,
/// so this module composes it from the shared limb loops above
/// exactly like the C body does: mpihelp_add_n() over the shorter
/// operand, then mpihelp_add_1() with that carry over the remaining
/// tail.  Lifted from mpi_add.rs when mpi_pow.rs became the second
/// consumer, so the group shares one copy.
///
/// # Safety
///
/// `res_ptr`, `s1_ptr` and `s2_ptr` must point to `s1_size`,
/// `s1_size` and `s2_size` limbs; they may alias, like the C.
#[inline]
pub unsafe fn mpihelp_add(
    res_ptr: *mut bindings::mpi_limb_t,
    s1_ptr: *mut bindings::mpi_limb_t,
    s1_size: c_int,
    s2_ptr: *mut bindings::mpi_limb_t,
    s2_size: c_int,
) -> bindings::mpi_limb_t {
    // SAFETY: caller contract, passed through.
    let mut cy = 0;
    if s2_size != 0 {
        // SAFETY: the three windows hold their declared limb counts.
        cy = unsafe { mpihelp_add_n(res_ptr, s1_ptr, s2_ptr, s2_size) };
    }
    if s1_size - s2_size != 0 {
        // SAFETY: both pointers move into their declared windows.
        cy = unsafe {
            mpihelp_add_1(
                res_ptr.add(s2_size as usize),
                s1_ptr.add(s2_size as usize),
                s1_size - s2_size,
                cy,
            )
        };
    }
    cy
}

/// mpihelp_sub (lib/crypto/mpi/mpi-inline.h): the `s2_size`-limb
/// operand at `s2_ptr` subtracted from the `s1_size`-limb operand
/// at `s1_ptr`, into `res_ptr`.
///
/// Returns the borrow out.  The static inline is invisible to bindgen,
/// so this module composes it from the shared limb loops above
/// exactly like the C body does: mpihelp_sub_n() over the shorter
/// operand, then mpihelp_sub_1() with that borrow over the remaining
/// tail.  Lifted from mpi_add.rs when mpi_pow.rs became the second
/// consumer, so the group shares one copy.
///
/// # Safety
///
/// `res_ptr`, `s1_ptr` and `s2_ptr` must point to `s1_size`,
/// `s1_size` and `s2_size` limbs; they may alias, like the C.
#[inline]
pub unsafe fn mpihelp_sub(
    res_ptr: *mut bindings::mpi_limb_t,
    s1_ptr: *mut bindings::mpi_limb_t,
    s1_size: c_int,
    s2_ptr: *mut bindings::mpi_limb_t,
    s2_size: c_int,
) -> bindings::mpi_limb_t {
    // SAFETY: caller contract, passed through.
    let mut cy = 0;
    if s2_size != 0 {
        // SAFETY: the three windows hold their declared limb counts.
        cy = unsafe { mpihelp_sub_n(res_ptr, s1_ptr, s2_ptr, s2_size) };
    }
    if s1_size - s2_size != 0 {
        // SAFETY: both pointers move into their declared windows.
        cy = unsafe {
            mpihelp_sub_1(
                res_ptr.add(s2_size as usize),
                s1_ptr.add(s2_size as usize),
                s1_size - s2_size,
                cy,
            )
        };
    }
    cy
}

/// mpihelp_cmp (lib/crypto/mpi/mpih-cmp.c): compares `size` limbs,
/// most significant first.
///
/// Returns 1 when op1 > op2, 0 when equal, -1 when op1 < op2; the C
/// object stays the provider for the still-C files, and the Rust side
/// of the group shares this copy so the consumers do not reimplement
/// the loop per file.
///
/// # Safety
///
/// `op1_ptr` and `op2_ptr` must each point to `size` limbs.
#[inline]
pub unsafe fn mpihelp_cmp(
    op1_ptr: *mut bindings::mpi_limb_t,
    op2_ptr: *mut bindings::mpi_limb_t,
    size: c_int,
) -> c_int {
    let mut i = size - 1;
    while i >= 0 {
        // SAFETY: `i` is in [0, size) inside the loop.
        let op1_word = unsafe { *op1_ptr.offset(i as isize) };
        let op2_word = unsafe { *op2_ptr.offset(i as isize) };
        if op1_word != op2_word {
            return if op1_word > op2_word { 1 } else { -1 };
        }
        i -= 1;
    }
    0
}

/// mpihelp_rshift (lib/crypto/mpi/generic_mpih-rshift.c): shifts the
/// `usize`-limb operand at `up` right by `cnt` bits into `wp` and
/// returns the bits shifted out.
///
/// The declaration lives in mpi-internal.h, which bindgen does not
/// see, so the C object stays the provider for the still-C files and
/// the Rust side of the group shares this copy so the consumers do
/// not reimplement the loop per file.
///
/// # Safety
///
/// `up` and `wp` must each point to at least `usize` limbs, with
/// `usize >= 1`; they may alias when the original `wp` does not lie
/// above `up` (the in-place case).  `cnt` must satisfy
/// 0 < cnt < BITS_PER_MPI_LIMB.
#[inline]
pub unsafe fn mpihelp_rshift(
    wp: *mut bindings::mpi_limb_t,
    up: *mut bindings::mpi_limb_t,
    usize: c_int,
    cnt: c_uint,
) -> bindings::mpi_limb_t {
    let sh_1 = cnt as usize;
    let sh_2 = usize::BITS as usize - sh_1;
    // SAFETY: mirrors the C, which reads up[0] before the loop; the
    // contract guarantees at least one limb.
    let mut high_limb = unsafe { *up };
    let retval = high_limb << sh_2;
    let mut low_limb = high_limb;
    // The C pre-decrements wp and writes wp[i] for i in 1..=usize, so
    // the result lands in wp[0..usize] of the original pointer; the
    // spelling here avoids pointer arithmetic below the array start.
    for i in 1..usize as usize {
        // SAFETY: `i - 1` and `i` stay inside the `usize`-limb
        // window; the forward walk matches the in-place aliasing
        // constraint of the C.
        high_limb = unsafe { *up.add(i) };
        unsafe { *wp.add(i - 1) = (low_limb >> sh_1) | (high_limb << sh_2) };
        low_limb = high_limb;
    }
    // SAFETY: the last result limb lands at wp[usize - 1].
    unsafe { *wp.add(usize as usize - 1) = low_limb >> sh_1 };
    retval
}
