// SPDX-License-Identifier: GPL-2.0

//! Modular exponentiation for multiprecision integers, mirror of
//! lib/crypto/mpi/mpi-pow.c.
//!
//! The single `extern "C"` `*_rs` symbol is the C ABI facade that
//! lib/crypto/mpi/mpi-pow.c forwards to when CONFIG_RUST=y and
//! CONFIG_MPILIB is built-in; the C file keeps the
//! `EXPORT_SYMBOL_GPL()`.  With CONFIG_RUST=n (or CONFIG_MPILIB=m,
//! where a module cannot link the vmlinux `_rs` symbols) the original
//! C implementation in lib/crypto/mpi/mpi-pow.c is used instead, so a
//! kernel without Rust support still links.
//!
//! The limb-space surface (mpi_alloc_limb_space / mpi_free_limb_space /
//! mpi_assign_limb_space / mpi_resize) comes from the mpiutil unit of
//! this module.  The limb loops that the C reaches through mpi-inline.h
//! static inlines come from the shared surface of `kernel::mpi`
//! (mpihelp_sub) and from the C objects through rust/helpers/mpi.c
//! (mpihelp_lshift, mpihelp_divrem, mpih_sqr_n_basecase, mpih_sqr_n,
//! mpihelp_mul, mpihelp_mul_karatsuba_case,
//! mpihelp_release_karatsuba_ctx), exactly the dependencies the C file
//! has.  count_leading_zeros() (linux/count_zeros.h) maps onto the
//! `leading_zeros()` of the limb type, cond_resched() onto
//! `bindings::cond_resched()`, swap() onto `mem::swap()` and the
//! BUG_ON()s onto `assert!()`, the established port conventions of
//! this module.
//!
//! mpihelp_add() and mpihelp_sub() moved from mpi_add.rs into mod.rs
//! when this file started consuming mpihelp_sub(), so the composite
//! inlines live next to the limb primitives they compose (the D16
//! scheduling note of the mpi-add review).
//!
//! # Divergence from C
//!
//! None.  mpi_powm_impl() maps one-to-one onto the C body: the
//! exponent-zero and zero-base shortcuts, the modulus normalization
//! shift, the base reduction, the deferred old-buffer handling when RES
//! aliases an input (assign_rp), the temporary copies of BASE, EXP and
//! MOD when RES overlaps them, the square-and-multiply loop with the
//! Karatsuba threshold and the growing tspace, the mod-shift undoing,
//! the negative-result correction and the final cleanup are identical.
//! The `goto leave` / `goto enomem` structure is spelled as a
//! labeled block whose break values select the return code before the
//! shared cleanup.  Signed int arithmetic is spelled with
//! `wrapping_*` to keep the exact C wrapping semantics instead of
//! panicking on overflow.
//!
//! # Removal path
//!
//! The C file stays as the carrier of the `EXPORT_SYMBOL_GPL()`; Rust
//! only emits `EXPORT_SYMBOL_RUST_GPL` (rust/exports.c), so the export
//! cannot move.  The C bodies can be reclaimed once every MPI caller has
//! migrated to the Rust surface, following the mpiutil removal-path
//! checklist.

use core::ffi::{c_int, c_long, c_uint, c_void};

use crate::bindings;
use crate::mpi::mpiutil::{
    mpi_alloc_limb_space_rs, mpi_assign_limb_space_rs, mpi_free_limb_space_rs, mpi_resize_rs,
};

/// ENOMEM (include/uapi/asm-generic/errno-base.h), the allocation
/// failure report.
const ENOMEM: c_int = -12;

/// EINVAL (include/uapi/asm-generic/errno-base.h), the mpi_powm()
/// zero-modulus report.
const EINVAL: c_int = -22;

/// KARATSUBA_THRESHOLD (lib/crypto/mpi/mpi-internal.h): operand size
/// above which the Karatsuba square and multiply run instead of the
/// basecase loops.
const KARATSUBA_THRESHOLD: c_int = 16;

/// BITS_PER_MPI_LIMB (include/linux/mpi.h): BITS_PER_LONG, the limb
/// width in bits (usize::BITS is the pointer width, equal to
/// BITS_PER_LONG on both LP64 and ILP32).
const BITS_PER_MPI_LIMB: c_int = usize::BITS as c_int;

/// struct karatsuba_ctx (lib/crypto/mpi/mpi-internal.h), layout
/// mirror.  mpi-internal.h is a source-directory header outside the
/// bindgen whitelist, so the type does not appear in
/// bindings_generated.rs and this module spells it out; the
/// rust/helpers/mpi.c side casts the pointer back to the real struct
/// (next, tspace, tspace_size, tp, tp_size).  The Rust side only
/// zero-initializes it and passes its address, like the C
/// `struct karatsuba_ctx karactx = {};`.
#[repr(C)]
struct karatsuba_ctx {
    next: *mut karatsuba_ctx,
    tspace: *mut bindings::mpi_limb_t,
    tspace_size: c_int,
    tp: *mut bindings::mpi_limb_t,
    tp_size: c_int,
}

impl karatsuba_ctx {
    /// The C zero-initializes the local
    /// `struct karatsuba_ctx karactx = {};`.
    fn zeroed() -> karatsuba_ctx {
        karatsuba_ctx {
            next: core::ptr::null_mut(),
            tspace: core::ptr::null_mut(),
            tspace_size: 0,
            tp: core::ptr::null_mut(),
            tp_size: 0,
        }
    }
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

/// mpi_powm(), C ABI entry point, see include/linux/mpi.h.
///
/// Computes `res = base ^ exp mod mod` the way the C
/// lib/crypto/mpi/mpi-pow.c does; see mpi_powm_impl() for the
/// structure of the mirror.
///
/// # Safety
///
/// `res`, `base`, `exp` and `mod_` must point to valid
/// `gcry_mpi` objects, exactly as the C API requires; `res` may
/// alias any of the three operands.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_powm_rs(
    res: *mut bindings::gcry_mpi,
    base: *mut bindings::gcry_mpi,
    exp: *mut bindings::gcry_mpi,
    mod_: *mut bindings::gcry_mpi,
) -> c_int {
    // SAFETY: the caller upholds the MPI validity contract above.
    unsafe { mpi_powm_impl(res, base, exp, mod_) }
}

/// Body of mpi_powm(), one-to-one with lib/crypto/mpi/mpi-pow.c.
///
/// The C control flow (two goto targets sharing one cleanup block) is
/// spelled as a labeled block: `break 'main ENOMEM` stands for
/// `goto enomem`, `break 'main 0` for `goto leave`, and the
/// cleanup below the block is the common `enomem:` label body.
///
/// # Safety
///
/// `res`, `base`, `exp` and `mod_` must point to valid
/// `gcry_mpi` objects, exactly as the C API requires; `res` may
/// alias any of the three operands.
unsafe fn mpi_powm_impl(
    res: *mut bindings::gcry_mpi,
    base: *mut bindings::gcry_mpi,
    exp: *mut bindings::gcry_mpi,
    mod_: *mut bindings::gcry_mpi,
) -> c_int {
    // SAFETY: facade contract; every raw dereference below operates on
    // the valid MPIs the caller passed, on freshly allocated limb
    // buffers, or on limb counts the C guarantees non-negative.
    unsafe {
        let mut mp_marker: *mut bindings::mpi_limb_t = core::ptr::null_mut();
        let mut bp_marker: *mut bindings::mpi_limb_t = core::ptr::null_mut();
        let mut ep_marker: *mut bindings::mpi_limb_t = core::ptr::null_mut();
        let mut karactx = karatsuba_ctx::zeroed();
        let mut xp_marker: *mut bindings::mpi_limb_t = core::ptr::null_mut();
        let mut tspace: *mut bindings::mpi_limb_t = core::ptr::null_mut();
        let mut rp: *mut bindings::mpi_limb_t;
        let mut ep: *mut bindings::mpi_limb_t;
        let mut mp: *mut bindings::mpi_limb_t;
        let mut bp: *mut bindings::mpi_limb_t;
        let mut assign_rp = 0;
        let mut tsize: c_int = 0;

        // mpi-pow.c reads the sizes and the initial pointers up front.
        let esize = (*exp).nlimbs;
        let msize = (*mod_).nlimbs;
        let size = msize.wrapping_mul(2);
        let msign = (*mod_).sign;

        rp = (*res).d;
        ep = (*exp).d;

        if msize == 0 {
            return EINVAL;
        }

        let rc: c_int = 'main: {
            if esize == 0 {
                // Exponent is zero, result is 1 mod MOD, i.e., 1 or 0
                // depending on if MOD equals 1.
                (*res).nlimbs = if msize == 1 && *(*mod_).d == 1 { 0 } else { 1 };
                if (*res).nlimbs != 0 {
                    if mpi_resize_rs(res, 1) < 0 {
                        break 'main ENOMEM;
                    }
                    rp = (*res).d;
                    *rp = 1;
                }
                (*res).sign = 0;
                break 'main 0;
            }

            // Normalize MOD (i.e. make its most significant bit set) as
            // required by mpn_divrem.  This will make the intermediate
            // values in the calculation slightly larger, but the correct
            // result is obtained after a final reduction using the
            // original MOD value.
            let mp_alloc = mpi_alloc_limb_space_rs(msize as c_uint);
            if mp_alloc.is_null() {
                break 'main ENOMEM;
            }
            mp_marker = mp_alloc;
            mp = mp_alloc;
            let mod_shift_cnt = (*(*mod_).d.add((msize - 1) as usize)).leading_zeros() as c_int;
            if mod_shift_cnt != 0 {
                // SAFETY: `mp` holds `msize` fresh limbs and
                // `(*mod_).d` holds `msize` readable limbs.
                bindings::mpihelp_lshift(mp, (*mod_).d, msize, mod_shift_cnt as c_uint);
            } else {
                // MPN_COPY(mp, mod->d, msize) expanded at its call site.
                for i in 0..msize {
                    *mp.add(i as usize) = *(*mod_).d.add(i as usize);
                }
            }

            let mut bsize = (*base).nlimbs;
            let bsign = (*base).sign;
            if bsize > msize {
                // The base is larger than the module.  Reduce it.
                // Allocate (BSIZE + 1) with space for remainder and
                // quotient.  (The quotient is (bsize - msize + 1) limbs.)
                let bp_alloc = mpi_alloc_limb_space_rs(bsize.wrapping_add(1) as c_uint);
                if bp_alloc.is_null() {
                    break 'main ENOMEM;
                }
                bp_marker = bp_alloc;
                // MPN_COPY(bp, base->d, bsize) expanded at its call site.
                for i in 0..bsize {
                    *bp_alloc.add(i as usize) = *(*base).d.add(i as usize);
                }
                // We don't care about the quotient, store it above the
                // remainder, at BP + MSIZE.
                // SAFETY: `bp_alloc` holds `bsize + 1` fresh
                // limbs; `mp` holds `msize` readable limbs.
                bindings::mpihelp_divrem(
                    bp_alloc.add(msize as usize),
                    0,
                    bp_alloc,
                    bsize,
                    mp,
                    msize,
                );
                bsize = msize;
                // Canonicalize the base, since we are going to multiply
                // with it quite a few times.
                // SAFETY: `bp_alloc` holds at least `bsize` limbs.
                mpn_normalize(bp_alloc, &mut bsize);
                bp = bp_alloc;
            } else {
                bp = (*base).d;
            }

            if bsize == 0 {
                (*res).nlimbs = 0;
                (*res).sign = 0;
                break 'main 0;
            }

            if (*res).alloced < size {
                // We have to allocate more space for RES.  If any of the
                // input parameters are identical to RES, defer
                // deallocation of the old space.
                if rp == ep || rp == mp || rp == bp {
                    let rp_alloc = mpi_alloc_limb_space_rs(size as c_uint);
                    if rp_alloc.is_null() {
                        break 'main ENOMEM;
                    }
                    rp = rp_alloc;
                    assign_rp = 1;
                } else {
                    if mpi_resize_rs(res, size as c_uint) < 0 {
                        break 'main ENOMEM;
                    }
                    rp = (*res).d;
                }
            } else {
                // Make BASE, EXP and MOD not overlap with RES.
                if rp == bp {
                    // RES and BASE are identical.  Allocate temp. space
                    // for BASE.  BUG_ON(bp_marker) in C.
                    assert!(bp_marker.is_null());
                    let bp_alloc = mpi_alloc_limb_space_rs(bsize as c_uint);
                    if bp_alloc.is_null() {
                        break 'main ENOMEM;
                    }
                    bp_marker = bp_alloc;
                    // MPN_COPY(bp, rp, bsize) expanded at its call site.
                    for i in 0..bsize {
                        *bp_alloc.add(i as usize) = *rp.add(i as usize);
                    }
                    bp = bp_alloc;
                }
                if rp == ep {
                    // RES and EXP are identical.  Allocate temp. space
                    // for EXP.
                    let ep_alloc = mpi_alloc_limb_space_rs(esize as c_uint);
                    if ep_alloc.is_null() {
                        break 'main ENOMEM;
                    }
                    ep_marker = ep_alloc;
                    // MPN_COPY(ep, rp, esize) expanded at its call site.
                    for i in 0..esize {
                        *ep_alloc.add(i as usize) = *rp.add(i as usize);
                    }
                    ep = ep_alloc;
                }
                if rp == mp {
                    // RES and MOD are identical.  Allocate temporary
                    // space for MOD.  BUG_ON(mp_marker) in C.
                    assert!(mp_marker.is_null());
                    let mp_alloc = mpi_alloc_limb_space_rs(msize as c_uint);
                    if mp_alloc.is_null() {
                        break 'main ENOMEM;
                    }
                    mp_marker = mp_alloc;
                    // MPN_COPY(mp, rp, msize) expanded at its call site.
                    for i in 0..msize {
                        *mp_alloc.add(i as usize) = *rp.add(i as usize);
                    }
                    mp = mp_alloc;
                }
            }

            // MPN_COPY(rp, bp, bsize) expanded at its call site.
            for i in 0..bsize {
                *rp.add(i as usize) = *bp.add(i as usize);
            }
            let mut rsize = bsize;
            let mut rsign = bsign;

            // The C opens a new block here so the loop locals (xp, e, c)
            // stay scoped to the loop; Rust scopes them directly.
            let xp_alloc = mpi_alloc_limb_space_rs(msize.wrapping_add(1).wrapping_mul(2) as c_uint);
            if xp_alloc.is_null() {
                break 'main ENOMEM;
            }
            xp_marker = xp_alloc;
            let mut xp = xp_alloc;

            let negative_result = ((*ep & 1) != 0 && (*base).sign != 0) as c_int;

            let mut i = esize - 1;
            let mut e = *ep.add(i as usize);
            let mut c = e.leading_zeros() as c_int;
            // shift the exp bits to the left, lose msb
            e = (e << c) << 1;
            c = BITS_PER_MPI_LIMB - 1 - c;

            // Main loop.
            //
            // Make the result be pointed to alternately by XP and RP.
            // This helps us avoid block copying, which would otherwise
            // be necessary with the overlap restrictions of
            // mpihelp_divmod.  With 50% probability the result after
            // this loop will be in the area originally pointed by RP
            // (==RES->d), and with 50% probability in the area
            // originally pointed to by XP.
            let carry_limb: bindings::mpi_limb_t;
            loop {
                while c != 0 {
                    let mut xsize: c_int;

                    if rsize < KARATSUBA_THRESHOLD {
                        // SAFETY: `xp` holds `2 * (msize + 1)` fresh
                        // limbs; `rp` holds `rsize` readable limbs.
                        bindings::mpih_sqr_n_basecase(xp, rp, rsize);
                    } else {
                        if tspace.is_null() {
                            tsize = rsize.wrapping_mul(2);
                            tspace = mpi_alloc_limb_space_rs(tsize as c_uint);
                            if tspace.is_null() {
                                break 'main ENOMEM;
                            }
                        } else if tsize < rsize.wrapping_mul(2) {
                            mpi_free_limb_space_rs(tspace);
                            tsize = rsize.wrapping_mul(2);
                            tspace = mpi_alloc_limb_space_rs(tsize as c_uint);
                            if tspace.is_null() {
                                break 'main ENOMEM;
                            }
                        }
                        // SAFETY: `tspace` holds `tsize` fresh
                        // limbs when non-null.
                        bindings::mpih_sqr_n(xp, rp, rsize, tspace);
                    }

                    xsize = rsize.wrapping_mul(2);
                    if xsize > msize {
                        // SAFETY: `xp` holds `2 * (msize + 1)`
                        // limbs, so `xp + msize` stays inside it for
                        // the quotient of an `xsize <= 2 * msize` limb
                        // dividend; `mp` holds `msize` limbs.
                        bindings::mpihelp_divrem(xp.add(msize as usize), 0, xp, xsize, mp, msize);
                        xsize = msize;
                    }

                    core::mem::swap(&mut rp, &mut xp);
                    rsize = xsize;

                    if (e as c_long) < 0 {
                        if bsize < KARATSUBA_THRESHOLD {
                            let mut tmp: bindings::mpi_limb_t = 0;
                            // SAFETY: `xp` holds the `rsize + bsize`
                            // product window; `rp` and `bp` hold
                            // their operand limbs; `tmp` is a valid
                            // out-parameter.
                            if bindings::mpihelp_mul(xp, rp, rsize, bp, bsize, &raw mut tmp) < 0 {
                                break 'main ENOMEM;
                            }
                        } else if bindings::mpihelp_mul_karatsuba_case(
                            xp,
                            rp,
                            rsize,
                            bp,
                            bsize,
                            &raw mut karactx as *mut karatsuba_ctx as *mut c_void,
                        ) < 0
                        {
                            break 'main ENOMEM;
                        }

                        xsize = rsize.wrapping_add(bsize);
                        if xsize > msize {
                            // SAFETY: same window reasoning as the square
                            // reduction above.
                            bindings::mpihelp_divrem(
                                xp.add(msize as usize),
                                0,
                                xp,
                                xsize,
                                mp,
                                msize,
                            );
                            xsize = msize;
                        }

                        core::mem::swap(&mut rp, &mut xp);
                        rsize = xsize;
                    }
                    e <<= 1;
                    c -= 1;
                    bindings::cond_resched();
                }

                i -= 1;
                if i < 0 {
                    break;
                }
                e = *ep.add(i as usize);
                c = BITS_PER_MPI_LIMB;
            }

            // We shifted MOD, the modulo reduction argument, left
            // MOD_SHIFT_CNT steps.  Adjust the result by reducing it
            // with the original MOD.
            //
            // Also make sure the result is put in RES->d (where it
            // already might be, see above).
            if mod_shift_cnt != 0 {
                // SAFETY: `(*res).d` receives `rsize` limbs and
                // `rp` holds `rsize` readable limbs, like the C.
                carry_limb = bindings::mpihelp_lshift((*res).d, rp, rsize, mod_shift_cnt as c_uint);
                rp = (*res).d;
                if carry_limb != 0 {
                    *rp.add(rsize as usize) = carry_limb;
                    rsize += 1;
                }
            } else {
                // MPN_COPY(res->d, rp, rsize) expanded at its call site.
                for i in 0..rsize {
                    *(*res).d.add(i as usize) = *rp.add(i as usize);
                }
                rp = (*res).d;
            }

            if rsize >= msize {
                // SAFETY: `rp` holds `rsize` limbs; `mp` holds
                // `msize` limbs.
                bindings::mpihelp_divrem(rp.add(msize as usize), 0, rp, rsize, mp, msize);
                rsize = msize;
            }

            // Remove any leading zero words from the result.
            if mod_shift_cnt != 0 {
                // SAFETY: `rp` holds `rsize` limbs; the in-place
                // shift matches the C call.
                crate::mpi::mpihelp_rshift(rp, rp, rsize, mod_shift_cnt as c_uint);
            }
            // SAFETY: `rp` holds `rsize` limbs.
            mpn_normalize(rp, &mut rsize);

            if negative_result != 0 && rsize != 0 {
                if mod_shift_cnt != 0 {
                    // SAFETY: `mp` holds `msize` limbs; the
                    // in-place shift matches the C call.
                    crate::mpi::mpihelp_rshift(mp, mp, msize, mod_shift_cnt as c_uint);
                }
                // SAFETY: `rp` and `mp` hold `rsize` and
                // `msize` limbs respectively.
                crate::mpi::mpihelp_sub(rp, mp, msize, rp, rsize);
                rsize = msize;
                rsign = msign;
                // SAFETY: `rp` holds `rsize` limbs.
                mpn_normalize(rp, &mut rsize);
            }
            (*res).nlimbs = rsize;
            (*res).sign = rsign;

            0
        };

        // enomem: the shared cleanup, like the C label body.
        // SAFETY: `karactx` was zero-initialized and only handed to
        // the karatsuba helpers, which own its fields.
        bindings::mpihelp_release_karatsuba_ctx(
            &raw mut karactx as *mut karatsuba_ctx as *mut c_void,
        );
        if assign_rp != 0 {
            mpi_assign_limb_space_rs(res, rp, size as c_uint);
        }
        if !mp_marker.is_null() {
            mpi_free_limb_space_rs(mp_marker);
        }
        if !bp_marker.is_null() {
            mpi_free_limb_space_rs(bp_marker);
        }
        if !ep_marker.is_null() {
            mpi_free_limb_space_rs(ep_marker);
        }
        if !xp_marker.is_null() {
            mpi_free_limb_space_rs(xp_marker);
        }
        if !tspace.is_null() {
            mpi_free_limb_space_rs(tspace);
        }
        rc
    }
}
