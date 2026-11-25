// SPDX-License-Identifier: GPL-2.0

//! Addition and subtraction for MPI, mirror of lib/crypto/mpi/mpi-add.c.
//!
//! The four `extern "C"` `*_rs` symbols are the C ABI facades that
//! lib/crypto/mpi/mpi-add.c forwards to when CONFIG_RUST=y and
//! CONFIG_MPILIB is built-in; the C file keeps the
//! `EXPORT_SYMBOL_GPL()`s.  With CONFIG_RUST=n (or CONFIG_MPILIB=m,
//! where a module cannot link the vmlinux `_rs` symbols) the original
//! C implementation in lib/crypto/mpi/mpi-add.c is used instead, so a
//! kernel without Rust support still links.
//!
//! The limb helpers mpihelp_add() and mpihelp_sub() are static inlines
//! of mpi-inline.h, invisible to bindgen; this module composes them
//! from the shared limb loops of `kernel::mpi` (mpihelp_add_n,
//! mpihelp_sub_n, mpihelp_add_1 and mpihelp_sub_1) exactly like the C
//! inline bodies do.  RESIZE_IF_NEEDED() and MPN_NORMALIZE() come from
//! mpi-internal.h, mirrored as the private helpers below; MPN_COPY()
//! is a plain loop, written out at its single call site the way the C
//! macro expands to.
//!
//! # Removal path
//!
//! The C file stays as the carrier of the `EXPORT_SYMBOL_GPL()`s;
//! Rust only emits `EXPORT_SYMBOL_RUST_GPL` (rust/exports.c), so the
//! exports cannot move.  The C bodies can be reclaimed once every MPI
//! caller has migrated to the Rust surface.

use core::ffi::{c_int, c_uint};

use crate::bindings;

/// ENOMEM (include/uapi/asm-generic/errno-base.h), the mpi_sub()
/// allocation failure report.
const ENOMEM: c_int = -12;

/// RESIZE_IF_NEEDED (lib/crypto/mpi/mpi-internal.h): grows the limb
/// array of `a` to `b` limbs through the mpiutil facade when the
/// current allocation is smaller, returns 0 otherwise.
///
/// # Safety
///
/// `a` must be a valid MPI, like the macro requires.
unsafe fn resize_if_needed(a: *mut bindings::gcry_mpi, b: c_int) -> c_int {
    // SAFETY: `a` is valid per the contract above.
    if unsafe { (*a).alloced } < b {
        // SAFETY: same validity; the C passes the int through the
        // unsigned parameter the same way.
        return unsafe { crate::mpi::mpiutil::mpi_resize_rs(a, b as c_uint) };
    }
    0
}

/// MPN_NORMALIZE (lib/crypto/mpi/mpi-internal.h): drops the leading
/// zero limbs, shrinking `*n` the way the macro mutates its `n`
/// argument.
///
/// # Safety
///
/// `d` must point to `*n` limbs.
unsafe fn mpn_normalize(d: *mut bindings::mpi_limb_t, n: &mut c_int) {
    // SAFETY: the caller passes `n` as the size of the window `d`
    // points to.
    while *n > 0 && unsafe { *d.add((*n - 1) as usize) } == 0 {
        *n -= 1;
    }
}

/// mpihelp_add (lib/crypto/mpi/mpi-inline.h): the `s2_size`-limb
/// operand at `s2_ptr` plus the `s1_size`-limb operand at
/// `s1_ptr`, into `res_ptr`.
///
/// Returns the carry out.  The static inline is invisible to bindgen,
/// so this module composes it from the shared limb loops of
/// `kernel::mpi` exactly like the C body does: mpihelp_add_n() over
/// the shorter operand, then mpihelp_add_1() with that carry over the
/// remaining tail.
///
/// # Safety
///
/// `res_ptr`, `s1_ptr` and `s2_ptr` must point to `s1_size`,
/// `s1_size` and `s2_size` limbs; they may alias, like the C.
unsafe fn mpihelp_add(
    res_ptr: *mut bindings::mpi_limb_t,
    s1_ptr: *mut bindings::mpi_limb_t,
    s1_size: c_int,
    s2_ptr: *mut bindings::mpi_limb_t,
    s2_size: c_int,
) -> bindings::mpi_limb_t {
    // SAFETY: caller contract, passed through.
    let mut cy = 0;
    if s2_size != 0 {
        cy = unsafe { crate::mpi::mpihelp_add_n(res_ptr, s1_ptr, s2_ptr, s2_size) };
    }
    if s1_size - s2_size != 0 {
        // SAFETY: both pointers move into their declared windows.
        cy = unsafe {
            crate::mpi::mpihelp_add_1(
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
/// so this module composes it from the shared limb loops of
/// `kernel::mpi` exactly like the C body does: mpihelp_sub_n() over
/// the shorter operand, then mpihelp_sub_1() with that borrow over the
/// remaining tail.
///
/// # Safety
///
/// `res_ptr`, `s1_ptr` and `s2_ptr` must point to `s1_size`,
/// `s1_size` and `s2_size` limbs; they may alias, like the C.
unsafe fn mpihelp_sub(
    res_ptr: *mut bindings::mpi_limb_t,
    s1_ptr: *mut bindings::mpi_limb_t,
    s1_size: c_int,
    s2_ptr: *mut bindings::mpi_limb_t,
    s2_size: c_int,
) -> bindings::mpi_limb_t {
    // SAFETY: caller contract, passed through.
    let mut cy = 0;
    if s2_size != 0 {
        cy = unsafe { crate::mpi::mpihelp_sub_n(res_ptr, s1_ptr, s2_ptr, s2_size) };
    }
    if s1_size - s2_size != 0 {
        // SAFETY: both pointers move into their declared windows.
        cy = unsafe {
            crate::mpi::mpihelp_sub_1(
                res_ptr.add(s2_size as usize),
                s1_ptr.add(s2_size as usize),
                s1_size - s2_size,
                cy,
            )
        };
    }
    cy
}

/// mpi_add(), C ABI entry point, see include/linux/mpi.h.
///
/// Adds `u` and `v` into `w`, handling the signs like the C and
/// normalizing the result the way MPN_NORMALIZE() does; the carry limb
/// of the same-sign path is stored like the C.  `w` may alias `u`
/// or `v`, exactly like the C.
///
/// # Safety
///
/// `w`, `u` and `v` must be valid MPIs, as C's mpi_add()
/// requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_add_rs(
    w: *mut bindings::gcry_mpi,
    u: *mut bindings::gcry_mpi,
    v: *mut bindings::gcry_mpi,
) -> c_int {
    // SAFETY: caller contract; the body mirrors mpi_add()
    // (lib/crypto/mpi/mpi-add.c) line for line.
    unsafe {
        let wp: *mut bindings::mpi_limb_t;
        let up: *mut bindings::mpi_limb_t;
        let vp: *mut bindings::mpi_limb_t;
        // The trailing underscore keeps the C name without shadowing
        // the primitive type.
        let usize_: c_int;
        let vsize: c_int;
        let mut wsize: c_int;
        let usign: c_int;
        let vsign: c_int;
        let mut wsign: c_int;

        if (*u).nlimbs < (*v).nlimbs {
            // Swap U and V.
            usize_ = (*v).nlimbs;
            usign = (*v).sign;
            vsize = (*u).nlimbs;
            vsign = (*u).sign;
            wsize = usize_ + 1;
            let err = resize_if_needed(w, wsize);
            if err != 0 {
                return err;
            }
            // These must be after realloc (u or v may be the same as w).
            up = (*v).d;
            vp = (*u).d;
        } else {
            usize_ = (*u).nlimbs;
            usign = (*u).sign;
            vsize = (*v).nlimbs;
            vsign = (*v).sign;
            wsize = usize_ + 1;
            let err = resize_if_needed(w, wsize);
            if err != 0 {
                return err;
            }
            // These must be after realloc (u or v may be the same as w).
            up = (*u).d;
            vp = (*v).d;
        }
        wp = (*w).d;
        wsign = 0;

        if vsize == 0 {
            // simple
            // The loop is MPN_COPY() expanded; both windows hold
            // `usize_` limbs per the contract and the resize above.
            for i in 0..usize_ {
                *wp.add(i as usize) = *up.add(i as usize);
            }
            wsize = usize_;
            wsign = usign;
        } else if usign != vsign {
            // different sign
            // This test is right since USIZE >= VSIZE.
            if usize_ != vsize {
                // SAFETY: the three windows hold their declared limb
                // counts per the contract.
                mpihelp_sub(wp, up, usize_, vp, vsize);
                wsize = usize_;
                // SAFETY: `wp` holds `usize_` limbs.
                mpn_normalize(wp, &mut wsize);
                wsign = usign;
            } else if crate::mpi::mpihelp_cmp(up, vp, usize_) < 0 {
                // SAFETY: `up` and `vp` hold `usize_` limbs for the
                // comparison.
                // SAFETY: the three windows hold `usize_` limbs.
                crate::mpi::mpihelp_sub_n(wp, vp, up, usize_);
                wsize = usize_;
                // SAFETY: `wp` holds `usize_` limbs.
                mpn_normalize(wp, &mut wsize);
                if usign == 0 {
                    wsign = 1;
                }
            } else {
                // SAFETY: the three windows hold `usize_` limbs.
                crate::mpi::mpihelp_sub_n(wp, up, vp, usize_);
                wsize = usize_;
                // SAFETY: `wp` holds `usize_` limbs.
                mpn_normalize(wp, &mut wsize);
                if usign != 0 {
                    wsign = 1;
                }
            }
        } else {
            // U and V have same sign.  Add them.
            // SAFETY: the three windows hold their declared limb
            // counts per the contract.
            let cy = mpihelp_add(wp, up, usize_, vp, vsize);
            // The carry limb follows the add window, inside the
            // resized allocation.
            *wp.add(usize_ as usize) = cy;
            wsize = (usize_ as bindings::mpi_limb_t + cy) as c_int;
            if usign != 0 {
                wsign = 1;
            }
        }

        (*w).nlimbs = wsize;
        (*w).sign = wsign;
        0
    }
}

/// mpi_sub(), C ABI entry point, see include/linux/mpi.h.
///
/// Subtracts `v` from `u` into `w` through a negated copy of
/// `v` and mpi_add(), exactly like the C.
///
/// # Safety
///
/// `w`, `u` and `v` must be valid MPIs, as C's mpi_sub()
/// requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_sub_rs(
    w: *mut bindings::gcry_mpi,
    u: *mut bindings::gcry_mpi,
    v: *mut bindings::gcry_mpi,
) -> c_int {
    // SAFETY: `v` is valid per the contract.
    let vv = unsafe { crate::mpi::mpiutil::mpi_copy_rs(v) };
    if vv.is_null() {
        return ENOMEM;
    }
    // SAFETY: `vv` is the fresh copy; the negated sign mirrors the C
    // `vv->sign = !vv->sign` (0 becomes 1, 1 becomes 0).
    unsafe {
        (*vv).sign = if (*vv).sign == 0 { 1 } else { 0 };
    }
    // SAFETY: `vv` is a valid MPI and mpi_add() handles the alias of
    // `w` with `u` or `v`.
    let err = unsafe { mpi_add_rs(w, u, vv) };
    // SAFETY: `vv` came from mpi_copy_rs().
    unsafe { crate::mpi::mpiutil::mpi_free_rs(vv) };
    err
}

/// mpi_addm(), C ABI entry point, see include/linux/mpi.h.
///
/// Computes `w = (u + v) mod m` through mpi_add() and the C
/// mpi_mod(); the `?:` chain of the C body is kept as-is.
///
/// # Safety
///
/// `w`, `u`, `v` and `m` must be valid MPIs, as C's mpi_addm()
/// requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_addm_rs(
    w: *mut bindings::gcry_mpi,
    u: *mut bindings::gcry_mpi,
    v: *mut bindings::gcry_mpi,
    m: *mut bindings::gcry_mpi,
) -> c_int {
    // SAFETY: caller contract, passed through to the callees.
    unsafe {
        let err = mpi_add_rs(w, u, v);
        if err != 0 {
            return err;
        }
        // SAFETY: `w` and `m` are valid; the aliased `w` as
        // dividend mirrors the C `mpi_mod(w, w, m)`.
        bindings::mpi_mod(w, w, m)
    }
}

/// mpi_subm(), C ABI entry point, see include/linux/mpi.h.
///
/// Computes `w = (u - v) mod m` through mpi_sub() and the C
/// mpi_mod(); the `?:` chain of the C body is kept as-is.
///
/// # Safety
///
/// `w`, `u`, `v` and `m` must be valid MPIs, as C's mpi_subm()
/// requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_subm_rs(
    w: *mut bindings::gcry_mpi,
    u: *mut bindings::gcry_mpi,
    v: *mut bindings::gcry_mpi,
    m: *mut bindings::gcry_mpi,
) -> c_int {
    // SAFETY: caller contract, passed through to the callees.
    unsafe {
        let err = mpi_sub_rs(w, u, v);
        if err != 0 {
            return err;
        }
        // SAFETY: `w` and `m` are valid; the aliased `w` as
        // dividend mirrors the C `mpi_mod(w, w, m)`.
        bindings::mpi_mod(w, w, m)
    }
}
