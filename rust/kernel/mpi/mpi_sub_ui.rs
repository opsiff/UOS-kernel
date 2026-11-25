// SPDX-License-Identifier: GPL-2.0

//! Subtract an unsigned integer from an MPI, mirror of
//! lib/crypto/mpi/mpi-sub-ui.c.
//!
//! The C file cannot call the Rust API directly: it goes through the
//! `extern "C"` `mpi_sub_ui_rs` symbol, and it keeps doing so,
//! because the C file carries the `EXPORT_SYMBOL_GPL()`.  With
//! CONFIG_RUST=n (or CONFIG_MPILIB=m) the original C implementation in
//! lib/crypto/mpi/mpi-sub-ui.c is used instead, so a kernel without
//! Rust support still links.
//!
//! The entry point mirrors mpi_sub_ui() (lib/crypto/mpi/mpi-sub-ui.c:39-79):
//! `w = u - vval`.  The limb space of `w` is grown through the C ABI
//! `mpi_resize()` (lib/crypto/mpi/mpiutil.c, the two-state shell of the
//! group) and the result is trimmed through `mpi_normalize()`
//! (lib/crypto/mpi/mpi-bit.c), which stays C in both states because it is
//! not an exported symbol.  The carry and borrow loops come from
//! `crate::mpi::mpihelp_add_1()` and `crate::mpi::mpihelp_sub_1()`,
//! the group copies of the two mpi-inline.h static inlines bindgen cannot
//! see.
//!
//! # Removal path
//!
//! The C file stays as the carrier of the `EXPORT_SYMBOL_GPL()`; Rust
//! only emits `EXPORT_SYMBOL_RUST_GPL` (rust/exports.c), so the export
//! cannot move.  The C body can be reclaimed once every MPI caller has
//! migrated to the Rust surface.

use core::ffi::{c_int, c_uint};

use crate::bindings;
use crate::ffi::c_ulong;
use crate::mpi::{mpihelp_add_1, mpihelp_sub_1};

/// ENOMEM (include/uapi/asm-generic/errno-base.h), the mpi_resize()
/// failure report, mirroring lib/crypto/mpi/mpi-sub-ui.c:42-43 and
/// lib/crypto/mpi/mpi-sub-ui.c:51-52.
const ENOMEM: c_int = -12;

/// mpi_sub_ui(), C ABI entry point, see include/linux/mpi.h.
///
/// Computes `w = u - vval` in the sign-magnitude limb format of the
/// library: negative `u` grows the magnitude, the single-limb case
/// smaller than `vval` flips the sign, and the trailing zero limbs
/// are stripped with mpi_normalize(), all exactly like the C body.
///
/// # Safety
///
/// `w` and `u` must be valid pointers to `mpi_alloc()`-allocated
/// MPIs; `w` may be equal to `u`, the aliasing case the C handles.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_sub_ui_rs(
    w: *mut bindings::gcry_mpi,
    u: *mut bindings::gcry_mpi,
    vval: c_ulong,
) -> c_int {
    // SAFETY: `u` is valid per the contract.
    let nlimbs = unsafe { (*u).nlimbs };
    if nlimbs == 0 {
        // SAFETY: `w` is valid per the contract.
        if unsafe { bindings::mpi_resize(w, 1) } < 0 {
            return ENOMEM;
        }
        // SAFETY: the resize above guaranteed one limb at `d`.
        unsafe {
            *(*w).d.add(0) = vval;
            (*w).nlimbs = (vval != 0) as c_int;
            (*w).sign = (vval != 0) as c_int;
        }
        return 0;
    }

    // If not space for W (and possible carry), increase space.
    // SAFETY: `w` is valid per the contract; nlimbs is positive.
    if unsafe { bindings::mpi_resize(w, nlimbs as c_uint + 1) } != 0 {
        return ENOMEM;
    }

    // SAFETY: `u` is valid per the contract.
    let sign = unsafe { (*u).sign };
    if sign != 0 {
        // SAFETY: `d` of both MPIs point to at least `nlimbs` limbs
        // after the resize; the two windows may alias.
        let cy = unsafe { mpihelp_add_1((*w).d, (*u).d, nlimbs, vval) };
        // SAFETY: the resize above guaranteed nlimbs + 1 limbs at `d`.
        unsafe {
            *(*w).d.add(nlimbs as usize) = cy;
            (*w).nlimbs = nlimbs + cy as c_int;
            (*w).sign = 1;
        }
    } else {
        // The signs are different.  Need exact comparison to determine
        // which operand to subtract from which.
        // SAFETY: `u` is valid per the contract; the limb read happens
        // only when nlimbs == 1, matching the C short circuit.
        if nlimbs == 1 && unsafe { *(*u).d } < vval {
            // SAFETY: the resize above guaranteed one limb at `d`, and
            // the guard above proved nlimbs == 1.
            unsafe {
                *(*w).d.add(0) = vval - *(*u).d;
                (*w).nlimbs = 1;
                (*w).sign = 1;
            }
        } else {
            // SAFETY: `d` of both MPIs point to at least `nlimbs` limbs
            // after the resize; the two windows may alias.
            unsafe {
                mpihelp_sub_1((*w).d, (*u).d, nlimbs, vval);
                // Size can decrease with at most one limb.
                (*w).nlimbs = nlimbs - (*(*w).d.add(nlimbs as usize - 1) == 0) as c_int;
                (*w).sign = 0;
            }
        }
    }

    // SAFETY: `w` is valid per the contract.
    unsafe { bindings::mpi_normalize(w) };
    0
}
