// SPDX-License-Identifier: GPL-2.0

//! Bit level functions for MPI, mirror of lib/crypto/mpi/mpi-bit.c.
//!
//! The C file cannot call the Rust API directly: it goes through these
//! `extern "C"` `*_rs` symbols, and it keeps doing so, because the C
//! file carries the `EXPORT_SYMBOL_GPL()`s.  With CONFIG_RUST=n (or
//! CONFIG_MPILIB=m) the original C implementation in
//! lib/crypto/mpi/mpi-bit.c is used instead, so a kernel without Rust
//! support still links.
//!
//! The four entry points mirror mpi_get_nbits(), mpi_test_bit(),
//! mpi_set_bit() and mpi_rshift() (lib/crypto/mpi/mpi-bit.c) line for
//! line.  mpi_normalize() stays C in both states: it is not part of
//! the GPL export surface, and the in-group consumers (mpi-cmp.c and
//! mpi-sub-ui.c) call it through `bindings::mpi_normalize`, so this
//! file calls it the same way instead of reimplementing the loop.
//! mpihelp_rshift() is declared in mpi-internal.h, which bindgen does
//! not see, so the module root carries the shared Rust copy;
//! generic_mpih-rshift.c keeps the C copy for the still-C consumers.
//! The resize path goes through the mpiutil mirror's mpi_resize_rs().

use core::ffi::{c_int, c_uint};

use crate::bindings;
use crate::mpi::mpiutil;

/// mpi_get_nbits(), C ABI entry point, see include/linux/mpi.h.
///
/// Returns the number of bits of `a` after stripping the trailing zero
/// limbs, like the C.
///
/// # Safety
///
/// `a` must be a valid MPI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_get_nbits_rs(a: *mut bindings::gcry_mpi) -> c_uint {
    // SAFETY: mirrors mpi_get_nbits() (lib/crypto/mpi/mpi-bit.c), which
    // normalizes before reading the limb count.
    unsafe { bindings::mpi_normalize(a) };
    // SAFETY: `a` is valid per the contract.
    let nlimbs = unsafe { (*a).nlimbs };
    if nlimbs != 0 {
        // SAFETY: `nlimbs` is nonzero, so the last limb exists.
        let alimb = unsafe { *((*a).d).add((nlimbs - 1) as usize) };
        // count_leading_zeros() is BITS_PER_LONG - fls64() for a
        // nonzero limb and BITS_PER_LONG for a zero one
        // (include/linux/count_zeros.h); mpi_limb_t is c_ulong, so
        // usize::leading_zeros() spells the same value.
        let lz: usize = if alimb != 0 {
            alimb.leading_zeros() as usize
        } else {
            usize::BITS as usize
        };
        (usize::BITS as usize - lz + (nlimbs as usize - 1) * (usize::BITS as usize)) as c_uint
    } else {
        0
    }
}

/// mpi_test_bit(), C ABI entry point, see include/linux/mpi.h.
///
/// Returns 1 when bit `n` of `a` is set and 0 when it is not; a bit
/// index past the last limb reads 0, like the C.
///
/// # Safety
///
/// `a` must be a valid MPI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_test_bit_rs(a: *mut bindings::gcry_mpi, n: c_uint) -> c_int {
    let limbno = (n / usize::BITS as c_uint) as usize;
    let bitno = n % usize::BITS as c_uint;
    // SAFETY: `a` is valid per the contract; the C compares the
    // unsigned limb index against the promoted limb count.
    if limbno as c_uint >= unsafe { (*a).nlimbs } as c_uint {
        return 0;
    }
    // SAFETY: `limbno` is below `nlimbs`, so the limb exists.
    let limb = unsafe { *((*a).d).add(limbno) };
    if limb & (1 << bitno) != 0 {
        1
    } else {
        0
    }
}

/// mpi_set_bit(), C ABI entry point, see include/linux/mpi.h.
///
/// Sets bit `n` of `a`, growing the limb array when the bit falls past
/// the current limb count; returns 0 on success and the negative errno
/// of the resize on failure.
///
/// # Safety
///
/// `a` must be a valid MPI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_set_bit_rs(a: *mut bindings::gcry_mpi, n: c_uint) -> c_int {
    let limbno = n / usize::BITS as c_uint;
    let bitno = n % usize::BITS as c_uint;
    // SAFETY: `a` is valid per the contract.
    if limbno >= unsafe { (*a).nlimbs } as c_uint {
        // SAFETY: same validity as above.
        let nlimbs = unsafe { (*a).nlimbs };
        let alloced = unsafe { (*a).alloced };
        // SAFETY: the [nlimbs, alloced) window lies inside the limb
        // array; the loop clears the garbage limbs between the valid
        // prefix and the allocation end, like the C.
        for i in nlimbs..alloced {
            unsafe { *((*a).d).add(i as usize) = 0 };
        }
        // SAFETY: mirrors mpi_resize(a, limbno + 1), which zeroes the
        // extension via kzalloc_objs().
        let err = unsafe { mpiutil::mpi_resize_rs(a, limbno + 1) };
        if err != 0 {
            return err;
        }
        // SAFETY: field write, mirroring the C.
        unsafe { (*a).nlimbs = (limbno + 1) as c_int };
    }
    // SAFETY: `limbno` is below `nlimbs` after the grow, so the limb
    // exists.
    unsafe { *((*a).d).add(limbno as usize) |= 1 << bitno };
    0
}

/// Body of mpi_rshift() (lib/crypto/mpi/mpi-bit.c): shifts the
/// `count`-limb window right by one limb in place, mirroring the C
/// loop `x->d[i] = x->d[i+nlimbs]; x->d[i] = 0; x->nlimbs -= nlimbs`.
///
/// # Safety
///
/// `x` must be a valid MPI with at least `count + shift` limbs.
unsafe fn shift_limbs_in_place(x: *mut bindings::gcry_mpi, count: usize, shift: usize) {
    // SAFETY: the two windows are the in-place copy the C loop
    // performs; every iteration reads a limb above the one it writes,
    // so the forward walk stays within the valid range.
    for i in 0..count {
        unsafe {
            *((*x).d).add(i) = *((*x).d).add(i + shift);
        }
    }
    // SAFETY: the limb just past the shifted block.
    unsafe { *((*x).d).add(count) = 0 };
    // SAFETY: field write, mirroring the C.
    unsafe { (*x).nlimbs = count as c_int };
}

/// mpi_rshift(), C ABI entry point, see include/linux/mpi.h.
///
/// Shifts `a` right by `n` bits into `x`, in place when the two
/// handles are the same; returns 0 on success and the negative errno
/// of the resize on failure.
///
/// # Safety
///
/// `x` and `a` must be valid MPIs (they may be the same handle).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_rshift_rs(
    x: *mut bindings::gcry_mpi,
    a: *mut bindings::gcry_mpi,
    n: c_uint,
) -> c_int {
    let nlimbs = n / usize::BITS as c_uint;
    let nbits = n % usize::BITS as c_uint;

    if x == a {
        // SAFETY: both handles are valid per the contract; the C
        // compares the unsigned shift count against the promoted limb
        // count.
        if nlimbs >= unsafe { (*x).nlimbs } as c_uint {
            // SAFETY: field write, the C early return.
            unsafe { (*x).nlimbs = 0 };
            return 0;
        }
        if nlimbs != 0 {
            // SAFETY: the guard above guarantees the shift stays
            // inside the limb array.
            let count = unsafe { (*x).nlimbs } as c_uint - nlimbs;
            unsafe { shift_limbs_in_place(x, count as usize, nlimbs as usize) };
        }
        // SAFETY: re-read after the in-place pass.
        if unsafe { (*x).nlimbs } != 0 && nbits != 0 {
            // SAFETY: the limb array holds `nlimbs` limbs and the
            // contract 0 < cnt < BITS_PER_MPI_LIMB holds, `nbits`
            // being a nonzero remainder of BITS_PER_MPI_LIMB.
            unsafe {
                super::mpihelp_rshift((*x).d, (*x).d, (*x).nlimbs, nbits);
            }
        }
    } else if nlimbs != 0 {
        // SAFETY: both handles are valid per the contract.
        let xsize = unsafe { (*a).nlimbs };
        // SAFETY: field write, mirroring the C.
        unsafe { (*x).sign = (*a).sign };
        // SAFETY: mirrors RESIZE_IF_NEEDED(x, xsize)
        // (lib/crypto/mpi/mpi-internal.h): resize only when the
        // current allocation is smaller.
        if (unsafe { (*x).alloced } as c_uint) < (xsize as c_uint) {
            // SAFETY: mirrors mpi_resize(x, xsize).
            let err = unsafe { mpiutil::mpi_resize_rs(x, xsize as c_uint) };
            if err != 0 {
                return err;
            }
        }
        // SAFETY: field write, mirroring the C.
        unsafe { (*x).nlimbs = xsize };
        // SAFETY: `xsize` is the limb count of `a`, so both arrays
        // hold that many limbs after the resize.
        for i in 0..xsize as usize {
            unsafe {
                *((*x).d).add(i) = *((*a).d).add(i);
            }
        }
        if nlimbs >= unsafe { (*x).nlimbs } as c_uint {
            // SAFETY: field write, the C early return.
            unsafe { (*x).nlimbs = 0 };
            return 0;
        }
        // SAFETY: the guard above guarantees the shift stays inside
        // the limb array.
        let count = unsafe { (*x).nlimbs } as c_uint - nlimbs;
        unsafe { shift_limbs_in_place(x, count as usize, nlimbs as usize) };
        if unsafe { (*x).nlimbs } != 0 && nbits != 0 {
            // SAFETY: same argument as the in-place branch.
            unsafe {
                super::mpihelp_rshift((*x).d, (*x).d, (*x).nlimbs, nbits);
            }
        }
    } else {
        // SAFETY: both handles are valid per the contract.
        let xsize = unsafe { (*a).nlimbs };
        // SAFETY: field write, mirroring the C.
        unsafe { (*x).sign = (*a).sign };
        // SAFETY: mirrors RESIZE_IF_NEEDED(x, xsize), as above.
        if (unsafe { (*x).alloced } as c_uint) < (xsize as c_uint) {
            // SAFETY: mirrors mpi_resize(x, xsize).
            let err = unsafe { mpiutil::mpi_resize_rs(x, xsize as c_uint) };
            if err != 0 {
                return err;
            }
        }
        // SAFETY: field write, mirroring the C.
        unsafe { (*x).nlimbs = xsize };
        if xsize != 0 {
            if nbits != 0 {
                // SAFETY: `xsize` limbs are available in both arrays;
                // the contract 0 < cnt < BITS_PER_MPI_LIMB holds.
                unsafe {
                    super::mpihelp_rshift((*x).d, (*a).d, (*x).nlimbs, nbits);
                }
            } else {
                // SAFETY: plain limb copy, the C `nbits == 0` path
                // (the rshift helper is unspecified for cnt == 0).
                for i in 0..xsize as usize {
                    unsafe {
                        *((*x).d).add(i) = *((*a).d).add(i);
                    }
                }
            }
        }
    }
    // MPN_NORMALIZE(x->d, x->nlimbs) (lib/crypto/mpi/mpi-internal.h).
    // SAFETY: `x` is valid per the contract.
    let mut final_nlimbs = unsafe { (*x).nlimbs };
    while final_nlimbs > 0 {
        // SAFETY: `final_nlimbs` is positive, so the limb exists.
        if unsafe { *((*x).d).add((final_nlimbs - 1) as usize) } != 0 {
            break;
        }
        final_nlimbs -= 1;
    }
    // SAFETY: field write, mirroring the C.
    unsafe { (*x).nlimbs = final_nlimbs };
    0
}
