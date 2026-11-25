// SPDX-License-Identifier: GPL-2.0

//! Utility functions for MPI, mirror of lib/crypto/mpi/mpiutil.c.
//!
//! The C file cannot call the Rust API directly: it goes through these
//! `extern "C"` `*_rs` symbols, and it keeps doing so, because the
//! C file carries the `EXPORT_SYMBOL_GPL()`s.  With CONFIG_RUST=n (or
//! CONFIG_MPILIB=m) the original C implementation in lib/crypto/mpi/
//! mpiutil.c is used instead, so a kernel without Rust support still
//! links.
//!
//! The allocation calls go through `bindings::krealloc_node_align()`
//! (rust/helpers/slab.c), the config-independent krealloc face the
//! in-tree allocator already uses: a NULL object plus the kmalloc
//! alignment makes it the `kmalloc()`/`kzalloc()` equivalent
//! regardless of CONFIG_KMALLOC_PARTITION_CACHES, and
//! `bindings::kfree()` / `bindings::kfree_sensitive()` free the
//! same way the C does.  The seven entry points mirror mpi_alloc(),
//! mpi_alloc_limb_space(), mpi_free_limb_space(),
//! mpi_assign_limb_space(), mpi_resize(), mpi_free() and mpi_copy()
//! (lib/crypto/mpi/mpiutil.c) line for line.
//!
//! # Removal path
//!
//! The C file stays as the carrier of the `EXPORT_SYMBOL_GPL()`s;
//! Rust only emits `EXPORT_SYMBOL_RUST_GPL` (rust/exports.c), so the
//! exports cannot move.  The C bodies can be reclaimed once every MPI
//! caller has migrated to the Rust surface; at that point also drop
//! the corresponding `_rs` ksymtab entries (or add them to the
//! rust_exports exclusion list), so no transitional export outlives
//! its consumer.

use core::ffi::{c_int, c_uint, c_void};

use crate::bindings;

/// ENOMEM (include/uapi/asm-generic/errno-base.h), the mpi_resize()
/// allocation failure report.
const ENOMEM: c_int = -12;

/// mpi_alloc(), C ABI entry point, see include/linux/mpi.h.
///
/// Allocates an MPI handle and, when `nlimbs` is nonzero, its limb
/// array.  All fields of the returned `struct gcry_mpi` are set like the
/// C body: `alloced` to `nlimbs`, `nlimbs`, `sign`, `flags` and
/// `nbits` to zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_alloc_rs(nlimbs: c_uint) -> *mut bindings::gcry_mpi {
    // SAFETY: mirrors kmalloc_obj(*a), i.e. kmalloc(sizeof(*a),
    // GFP_KERNEL) without zeroing; every field is set below, exactly
    // like the C body.
    let a = unsafe {
        bindings::krealloc_node_align(
            core::ptr::null(),
            core::mem::size_of::<bindings::gcry_mpi>(),
            bindings::ARCH_KMALLOC_MINALIGN,
            bindings::GFP_KERNEL,
            bindings::NUMA_NO_NODE,
        )
    } as *mut bindings::gcry_mpi;
    if a.is_null() {
        return a;
    }
    if nlimbs != 0 {
        // SAFETY: mirrors mpi_alloc_limb_space(nlimbs).
        let d = unsafe { mpi_alloc_limb_space_rs(nlimbs) };
        if d.is_null() {
            // SAFETY: `a` came from the allocation above.
            unsafe { bindings::kfree(a as *const c_void) };
            return core::ptr::null_mut();
        }
        // SAFETY: field write on the freshly allocated struct.
        unsafe { (*a).d = d };
    } else {
        // SAFETY: field write on the freshly allocated struct.
        unsafe { (*a).d = core::ptr::null_mut() };
    }
    // SAFETY: field writes on the freshly allocated struct, in the C
    // order (lib/crypto/mpi/mpiutil.c).
    unsafe {
        (*a).alloced = nlimbs as c_int;
        (*a).nlimbs = 0;
        (*a).sign = 0;
        (*a).flags = 0;
        (*a).nbits = 0;
    }
    a
}

/// mpi_alloc_limb_space(), C ABI entry point, the limb array
/// allocator of mpi-internal.h.
///
/// Allocates `nlimbs` limbs with kmalloc(); a zero length returns NULL,
/// like the C.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_alloc_limb_space_rs(nlimbs: c_uint) -> *mut bindings::mpi_limb_t {
    // SAFETY: mirrors the C: len = nlimbs * sizeof(mpi_limb_t), NULL
    // when zero, else kmalloc(len, GFP_KERNEL).  wrapping_mul matches
    // the C bare multiply, which wraps on ILP32 (4-byte limb, nlimbs
    // over 2^30) and never wraps on the LP64 targets the B route
    // builds.
    let len = (nlimbs as usize).wrapping_mul(core::mem::size_of::<bindings::mpi_limb_t>());
    if len == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: NULL object plus kmalloc alignment equals kmalloc(),
    // as the C does.
    (unsafe {
        bindings::krealloc_node_align(
            core::ptr::null(),
            len,
            bindings::ARCH_KMALLOC_MINALIGN,
            bindings::GFP_KERNEL,
            bindings::NUMA_NO_NODE,
        )
    }) as *mut bindings::mpi_limb_t
}

/// mpi_free_limb_space(), C ABI entry point, see mpi-internal.h.
///
/// Frees the limb array with kfree_sensitive(); NULL is a no-op, like
/// the C.
///
/// # Safety
///
/// `a` must be NULL or come from mpi_alloc_limb_space().
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_free_limb_space_rs(a: *mut bindings::mpi_limb_t) {
    if a.is_null() {
        return;
    }
    // SAFETY: `a` came from the limb allocator per the contract.
    unsafe { bindings::kfree_sensitive(a as *const c_void) };
}

/// mpi_assign_limb_space(), C ABI entry point, see mpi-internal.h.
///
/// Replaces the limb array of `a` with `ap`, freeing the previous
/// one, like the C.
///
/// # Safety
///
/// `a` must be a valid MPI; `ap` must be NULL or a limb array of
/// `nlimbs` limbs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_assign_limb_space_rs(
    a: *mut bindings::gcry_mpi,
    ap: *mut bindings::mpi_limb_t,
    nlimbs: c_uint,
) {
    // SAFETY: `a` is valid per the contract; frees the current limb
    // array first, mirroring the C order.
    unsafe { mpi_free_limb_space_rs((*a).d) };
    // SAFETY: field writes, mirroring the C.
    unsafe {
        (*a).d = ap;
        (*a).alloced = nlimbs as c_int;
    }
}

/// mpi_resize(), C ABI entry point, see include/linux/mpi.h.
///
/// Grows the limb array of `a` to `nlimbs`, zeroing the extension
/// (kzalloc_objs) and copying the prefix, like the C; returns 0 on
/// success and -ENOMEM on failure.  A request at or below the current
/// `alloced` size is a no-op.
///
/// # Safety
///
/// `a` must be a valid MPI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_resize_rs(a: *mut bindings::gcry_mpi, nlimbs: c_uint) -> c_int {
    // SAFETY: `a` is valid per the contract.
    let alloced = unsafe { (*a).alloced };
    if nlimbs <= alloced as c_uint {
        return 0;
    }
    // SAFETY: same validity as above, one logical section.
    let old_d = unsafe { (*a).d };
    // SAFETY: mirrors kzalloc_objs(mpi_limb_t, nlimbs): a zeroed
    // kmalloc whose size_mul() saturates and fails on overflow, so
    // checked_mul reports -ENOMEM the same way.  LP64 never overflows
    // a 32-bit limb count times 8; ILP32 does.
    let Some(new_len) = (nlimbs as usize).checked_mul(core::mem::size_of::<bindings::mpi_limb_t>())
    else {
        return ENOMEM;
    };
    if !old_d.is_null() {
        // SAFETY: the zeroed allocation above.
        let p = unsafe {
            bindings::krealloc_node_align(
                core::ptr::null(),
                new_len,
                bindings::ARCH_KMALLOC_MINALIGN,
                bindings::GFP_KERNEL | bindings::__GFP_ZERO,
                bindings::NUMA_NO_NODE,
            )
        } as *mut bindings::mpi_limb_t;
        if p.is_null() {
            return ENOMEM;
        }
        // SAFETY: memcpy of the `alloced` limbs; `p` is fresh, so the
        // ranges are disjoint.
        unsafe { core::ptr::copy_nonoverlapping(old_d, p, alloced as usize) };
        // SAFETY: frees the old limb array, mirroring the C.
        unsafe { bindings::kfree_sensitive(old_d as *const c_void) };
        // SAFETY: field write, mirroring the C.
        unsafe { (*a).d = p };
    } else {
        // SAFETY: the zeroed allocation above.
        let p = unsafe {
            bindings::krealloc_node_align(
                core::ptr::null(),
                new_len,
                bindings::ARCH_KMALLOC_MINALIGN,
                bindings::GFP_KERNEL | bindings::__GFP_ZERO,
                bindings::NUMA_NO_NODE,
            )
        } as *mut bindings::mpi_limb_t;
        if p.is_null() {
            return ENOMEM;
        }
        // SAFETY: field write, mirroring the C.
        unsafe { (*a).d = p };
    }
    // SAFETY: field write, mirroring the C.
    unsafe { (*a).alloced = nlimbs as c_int };
    0
}

/// mpi_free(), C ABI entry point, see include/linux/mpi.h.
///
/// Frees the limb array (with kfree_sensitive(), also when the bit-2
/// flag marks an m_alloced array) and the MPI handle, warning like the
/// C when any flag outside the three known bits is set.
///
/// # Safety
///
/// `a` must be NULL or a valid MPI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_free_rs(a: *mut bindings::gcry_mpi) {
    if a.is_null() {
        return;
    }
    // SAFETY: `a` is valid per the contract.
    let flags = unsafe { (*a).flags };
    // SAFETY: same validity as above.
    let d = unsafe { (*a).d };
    if flags & 4 != 0 {
        // SAFETY: mirrors kfree_sensitive(a->d); NULL is a no-op.
        unsafe { bindings::kfree_sensitive(d as *const c_void) };
    } else {
        // SAFETY: mirrors mpi_free_limb_space(a->d).
        unsafe { mpi_free_limb_space_rs(d) };
    }
    if flags & !7 != 0 {
        // SAFETY: static NUL-terminated message, the C pr_info() text.
        unsafe { bindings::pr_info_str(b"invalid flag value in mpi\n\0".as_ptr()) };
    }
    // SAFETY: `a` was allocated by mpi_alloc().
    unsafe { bindings::kfree(a as *const c_void) };
}

/// mpi_copy(), C ABI entry point, see include/linux/mpi.h.
///
/// Allocates a copy of `a` with the limbs copied transparently; the
/// immutable (bit 4) and constant (bit 5) flags are reset, like the C.
/// NULL in, NULL out.
///
/// # Safety
///
/// `a` must be NULL or a valid MPI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_copy_rs(a: *mut bindings::gcry_mpi) -> *mut bindings::gcry_mpi {
    if a.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `a` is valid per the contract.
    let nlimbs = unsafe { (*a).nlimbs };
    // SAFETY: mirrors mpi_alloc(a->nlimbs); the C passes the int
    // through the unsigned parameter the same way.
    let b = unsafe { mpi_alloc_rs(nlimbs as c_uint) };
    if b.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `b` is the fresh allocation; `a` is valid.
    unsafe {
        (*b).nlimbs = nlimbs;
        (*b).sign = (*a).sign;
        (*b).flags = (*a).flags;
        (*b).flags &= !(16 | 32);
    }
    // SAFETY: both limb arrays hold `nlimbs` limbs; the copy loop
    // mirrors the C (lib/crypto/mpi/mpiutil.c).
    for i in 0..nlimbs {
        unsafe {
            *((*b).d).add(i as usize) = *((*a).d).add(i as usize);
        }
    }
    b
}
