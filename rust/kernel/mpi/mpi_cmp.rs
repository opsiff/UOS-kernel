// SPDX-License-Identifier: GPL-2.0

//! MPI comparison, mirror of lib/crypto/mpi/mpi-cmp.c.
//!
//! The C file keeps the ABI and the `EXPORT_SYMBOL_GPL()`s and
//! forwards to `mpi_cmp_ui_rs()` and `mpi_cmp_rs()` here when
//! CONFIG_RUST=y and CONFIG_MPILIB is built-in.  With CONFIG_RUST=n,
//! or CONFIG_MPILIB=m where the Rust side is gated off (the kernel
//! crate is always built in, and its non-exported mpi_normalize()
//! dependency would land in the mpi.ko module), the original C
//! implementation in lib/crypto/mpi/mpi-cmp.c is used instead, so a
//! kernel without Rust support still links.
//!
//! The in-tree consumers call the two symbols through the C shell:
//! crypto/dh.c (dh_is_pubkey_valid() and its caller paths) and
//! crypto/rsa.c (rsa_check_key_length() and the exponent checks).
//! None of them is gated on CONFIG_RUST, so the C ABI stays.
//!
//! # Why mpi_normalize() stays in C
//!
//! `mpi_normalize()` is declared in include/linux/mpi.h but not
//! exported; it lives in lib/crypto/mpi/mpi-bit.c, whose Rust half
//! arrives later in the D16 window.  Both states call the same C
//! function through `bindings::mpi_normalize()`, so the normalization
//! behaviour cannot diverge between them.
//!
//! # Why mpihelp_cmp() comes from the shared surface
//!
//! `mpihelp_cmp()` (lib/crypto/mpi/mpih-cmp.c) is declared only in
//! mpi-internal.h, which sits outside the bindings whitelist, and the
//! file stays C for the window.  The group shares one copy of the limb
//! loop in the kernel::mpi surface (mod.rs) instead of reimplementing
//! it per consumer.
//!
//! # Removal path
//!
//! The C file stays as the carrier of the `EXPORT_SYMBOL_GPL()`s;
//! Rust only emits `EXPORT_SYMBOL_RUST_GPL` (rust/exports.c), so the
//! exports cannot move.  The C bodies can be reclaimed once the two
//! consumers migrate to a Rust MPI API; the two `_rs` facades keep
//! their automatic GPL export (the mpiutil convention, no
//! rust_exports filter entries), so the shell retirement must drop
//! both ksymtab entries together with the `_rs` names.
//!
//! # Divergence from C
//!
//! None.  The two facades mirror lib/crypto/mpi/mpi-cmp.c operation
//! for operation, including the early `nlimbs == 0` return of
//! mpi_cmp_ui() that commit 9e47a758b7016 ("crypto: lib/mpi - avoid
//! null pointer deref in mpi_cmp_ui()") added against the null
//! dereference, and the sign handling of mpi_cmp().

use core::ffi::c_int;

use crate::ffi::c_ulong;

use super::mpihelp_cmp;

use crate::bindings;

/// mpi_cmp_ui(), C ABI entry point, see include/linux/mpi.h.
///
/// Normalizes `u`, then compares it with the limb-sized value `v`,
/// like the C body: 0 for equality, -1 when `u` is smaller and 1 when
/// `u` is larger.  A negative `u` is smaller than any non-negative
/// `v`, and a normalized `u` of zero limbs is smaller than every
/// nonzero `v`.
///
/// # Safety
///
/// `u` must point to a valid `struct gcry_mpi` whose `d` holds
/// `nlimbs` limbs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_cmp_ui_rs(u: *mut bindings::gcry_mpi, v: c_ulong) -> c_int {
    // SAFETY: `u` is valid per the contract; mirrors the C call to
    // mpi_normalize().
    unsafe { bindings::mpi_normalize(u) };
    // SAFETY: `u` is valid per the contract.
    let nlimbs = unsafe { (*u).nlimbs };
    if nlimbs == 0 {
        return if v == 0 { 0 } else { -1 };
    }
    // SAFETY: `u` is valid per the contract.
    if unsafe { (*u).sign } != 0 {
        return -1;
    }
    if nlimbs > 1 {
        return 1;
    }
    // SAFETY: `u` is valid and carries exactly one limb here.
    let d0 = unsafe { *(*u).d };
    if d0 == v {
        0
    } else if d0 > v {
        1
    } else {
        -1
    }
}

/// mpi_cmp(), C ABI entry point, see include/linux/mpi.h.
///
/// Normalizes both operands, then compares them by sign first and by
/// limb magnitude second, like the C body.  Returns 0 when the
/// operands are equal and a value with the comparison's sign
/// otherwise; when both signs are equal and the limb counts differ,
/// the raw nlimbs difference is returned, exactly like the C body, so
/// callers must only rely on the sign.
///
/// # Safety
///
/// `u` and `v` must each point to a valid `struct gcry_mpi` whose `d`
/// holds `nlimbs` limbs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_cmp_rs(
    u: *mut bindings::gcry_mpi,
    v: *mut bindings::gcry_mpi,
) -> c_int {
    // SAFETY: both operands are valid per the contract; mirrors the
    // two C calls to mpi_normalize().
    unsafe {
        bindings::mpi_normalize(u);
        bindings::mpi_normalize(v);
    }
    // SAFETY: both operands are valid per the contract.
    let (unlimbs, vnlimbs) = unsafe { ((*u).nlimbs, (*v).nlimbs) };
    // SAFETY: same validity as above.
    let (usign, vsign) = unsafe { ((*u).sign, (*v).sign) };
    if usign == 0 && vsign != 0 {
        return 1;
    }
    if usign != 0 && vsign == 0 {
        return -1;
    }
    if unlimbs != vnlimbs && usign == 0 && vsign == 0 {
        // The limb counts are non-negative, so the difference always
        // fits in an i32; wrapping_sub mirrors the C int subtraction
        // bit for bit under the default overflow checks.
        return unlimbs.wrapping_sub(vnlimbs);
    }
    if unlimbs != vnlimbs && usign != 0 && vsign != 0 {
        return vnlimbs.wrapping_sub(unlimbs);
    }
    if unlimbs == 0 {
        return 0;
    }
    // SAFETY: the limb windows of the two operands hold `unlimbs`
    // limbs per the contract.
    let cmp = unsafe { mpihelp_cmp((*u).d, (*v).d, unlimbs) };
    if usign != 0 {
        -cmp
    } else {
        cmp
    }
}
