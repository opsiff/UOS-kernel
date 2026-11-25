// SPDX-License-Identifier: GPL-2.0

//! Multiplication for multiprecision integers, mirror of
//! lib/crypto/mpi/mpi-mul.c.
//!
//! The C file cannot call the Rust API directly: it goes through these
//! `extern "C"` `*_rs` symbols, and it keeps doing so, because the C
//! file carries the `EXPORT_SYMBOL_GPL()`s.  With CONFIG_RUST=n (or
//! CONFIG_MPILIB=m) the original C implementation in lib/crypto/mpi/
//! mpi-mul.c is used instead, so a kernel without Rust support still
//! links.
//!
//! The two entry points mirror mpi_mul() (lib/crypto/mpi/mpi-mul.c:25-84
//! of the baseline commit) and mpi_mulm() (:86-90).  Both exports are
//! GPL-only, so the C file is kept as the ABI carrier.  The `_rs` names
//! are deliberately not denylisted in the `rust_exports` filter of
//! rust/Makefile, like the rest of the MPI group: CONFIG_MPILIB is a
//! tristate and out-of-tree consumers may resolve the C exports through
//! the module, so the Rust halves stay reachable (the zstd_common shape).
//!
//! The limb-space surface (mpi_alloc_limb_space / mpi_free_limb_space /
//! mpi_assign_limb_space / mpi_resize) comes from the mpiutil unit of this
//! module; the limb multiplication comes from the C mpihelp_mul() through
//! rust/helpers/mpi.c, and mpi_mulm() reduces with the C mpi_tdiv_r() of
//! the still-C mpi-div unit, the same dependencies the C file has.
//!
//! # Divergence from C
//!
//! None.  mpi_mul_impl() maps one-to-one onto the C body: the swap of U
//! and V, the `wsize = usize + vsize` width arithmetic, the in-place
//! operand aliasing handling (temporary copy when W overlaps U or V), the
//! `wsize -= cy ? 0 : 1` carry normalization and the error unwind
//! (mpi_free_limb_space of the assigned buffer, free of the temporary,
//! return the error) are identical.  The signed int arithmetic is spelled
//! with `wrapping_*` to keep the exact C wrapping semantics instead of
//! panicking on overflow.
//!
//! # Removal path
//!
//! The C file stays as the carrier of the `EXPORT_SYMBOL_GPL()`s; the C
//! bodies can be reclaimed once every MPI caller has migrated to the Rust
//! surface, following the mpiutil removal-path checklist.

use core::ffi::{c_int, c_uint};

use crate::bindings;
use crate::mpi::mpiutil::{
    mpi_alloc_limb_space_rs, mpi_assign_limb_space_rs, mpi_free_limb_space_rs, mpi_resize_rs,
};

/// ENOMEM (include/uapi/asm-generic/errno-base.h), the allocation failure
/// report.
const ENOMEM: c_int = -12;

/// mpi_mul(), C ABI entry point, see include/linux/mpi.h.
///
/// Multiplies `u` by `v` and stores the product in `w`.  The caller
/// keeps ownership of all three objects; `w` may alias `u` or `v`
/// (lib/crypto/mpi/mpi-mul.c:25-84).
///
/// # Safety
///
/// `w`, `u` and `v` must point to valid `gcry_mpi` objects, exactly
/// as the C API requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_mul_rs(
    w: *mut bindings::gcry_mpi,
    u: *mut bindings::gcry_mpi,
    v: *mut bindings::gcry_mpi,
) -> c_int {
    // SAFETY: the caller upholds the MPI validity contract above.
    unsafe { mpi_mul_impl(w, u, v) }
}

/// mpi_mulm(), C ABI entry point, see include/linux/mpi.h.
///
/// Multiplies `u` by `v` and stores the product reduced modulo `m` in
/// `w` (lib/crypto/mpi/mpi-mul.c:86-90): the multiply of mpi_mul()
/// followed by the truncating mpi_tdiv_r() remainder.
///
/// # Safety
///
/// `w`, `u`, `v` and `m` must point to valid `gcry_mpi` objects,
/// exactly as the C API requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_mulm_rs(
    w: *mut bindings::gcry_mpi,
    u: *mut bindings::gcry_mpi,
    v: *mut bindings::gcry_mpi,
    m: *mut bindings::gcry_mpi,
) -> c_int {
    // SAFETY: the caller upholds the MPI validity contract above.
    let err = unsafe { mpi_mul_impl(w, u, v) };
    if err != 0 {
        return err;
    }
    // SAFETY: `w` and `m` are valid MPIs; mpi_tdiv_r() takes the
    // remainder of `w` by `m` in place, like the C
    // `mpi_tdiv_r(w, w, m)`.
    unsafe { bindings::mpi_tdiv_r(w, w, m) }
}

/// Body of mpi_mul(), one-to-one with lib/crypto/mpi/mpi-mul.c:25-84.
///
/// # Safety
///
/// `w`, `u` and `v` must point to valid `gcry_mpi` objects, exactly
/// as the C API requires; `w` may alias `u` or `v`.
unsafe fn mpi_mul_impl(
    w: *mut bindings::gcry_mpi,
    u: *mut bindings::gcry_mpi,
    v: *mut bindings::gcry_mpi,
) -> c_int {
    // SAFETY: `w`, `u` and `v` point to valid `gcry_mpi` objects
    // (facade contract); every raw dereference and extern call below
    // operates on those objects, on the fresh temporary buffers allocated
    // here, or on limb counts the C caller guarantees to be non-negative.
    unsafe {
        // Swap U and V so usize >= vsize (mpi-mul.c:31-45).
        let (usize_l, usign, mut up, vsize_l, vsign, mut vp) = if (*u).nlimbs < (*v).nlimbs {
            (
                (*v).nlimbs,
                (*v).sign,
                (*v).d,
                (*u).nlimbs,
                (*u).sign,
                (*u).d,
            )
        } else {
            (
                (*u).nlimbs,
                (*u).sign,
                (*u).d,
                (*v).nlimbs,
                (*v).sign,
                (*v).d,
            )
        };
        let sign_product = usign ^ vsign;
        let mut wp = (*w).d;
        let mut wsize = usize_l.wrapping_add(vsize_l);
        let mut assign_wp = false;
        let mut tmp_limb = core::ptr::null_mut();

        // Ensure W has space enough to store the result (mpi-mul.c:49-76).
        if (*w).alloced < wsize {
            if wp == up || wp == vp {
                wp = mpi_alloc_limb_space_rs(wsize as c_uint);
                if wp.is_null() {
                    return ENOMEM;
                }
                assign_wp = true;
            } else {
                let err = mpi_resize_rs(w, wsize as c_uint);
                if err != 0 {
                    return err;
                }
                wp = (*w).d;
            }
        } else if wp == up {
            // W and U are identical: allocate temporary space for U and
            // copy the operand away (mpi-mul.c:62-70).
            up = mpi_alloc_limb_space_rs(usize_l as c_uint);
            tmp_limb = up;
            if up.is_null() {
                return ENOMEM;
            }
            if wp == vp {
                vp = up;
            }
            // SAFETY: `up` is the freshly allocated temporary, so it does
            // not overlap `wp`; `wp` holds `usize_l` readable limbs.
            core::ptr::copy_nonoverlapping(wp, up, usize_l as usize);
        } else if wp == vp {
            // W and V are identical: allocate temporary space for V and
            // copy the operand away (mpi-mul.c:71-75).
            vp = mpi_alloc_limb_space_rs(vsize_l as c_uint);
            tmp_limb = vp;
            if vp.is_null() {
                return ENOMEM;
            }
            // SAFETY: non-overlap as above.
            core::ptr::copy_nonoverlapping(wp, vp, vsize_l as usize);
        }

        // Multiply (mpi-mul.c:78-85).
        let mut err = 0;
        if vsize_l == 0 {
            wsize = 0;
        } else {
            let mut cy: bindings::mpi_limb_t = 0;
            // SAFETY: `wp` holds `wsize` writable limbs; `up` and
            // `vp` hold `usize_l`/`vsize_l` readable limbs; `cy`
            // is a valid out-parameter.
            err = bindings::mpihelp_mul(wp, up, usize_l, vp, vsize_l, &raw mut cy);
            if err != 0 {
                if assign_wp {
                    mpi_free_limb_space_rs(wp);
                }
            } else {
                // The top limb of the product carries the final carry:
                // one limb less when it is zero (mpi-mul.c:84).
                wsize = wsize.wrapping_sub(if cy != 0 { 0 } else { 1 });
            }
        }

        // Store the result (mpi-mul.c:87-90).
        if err == 0 {
            if assign_wp {
                mpi_assign_limb_space_rs(w, wp, wsize as c_uint);
            }
            (*w).nlimbs = wsize;
            (*w).sign = sign_product;
        }
        if !tmp_limb.is_null() {
            mpi_free_limb_space_rs(tmp_limb);
        }
        err
    }
}
