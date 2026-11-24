// SPDX-License-Identifier: GPL-2.0

//! MMIO copy loops, mirror of `lib/iomap_copy.c`.
//!
//! The three `__io*32_copy()` functions copy data between kernel memory
//! and MMIO space in units of 32 or 64 bits at a time.  The order of
//! access is not guaranteed and no memory barrier is performed
//! afterwards, exactly as the kernel-doc of the C file states.
//! `lib/iomap_copy.c` keeps the `EXPORT_SYMBOL_GPL()`s and forwards the
//! three exports to the `_rs` entry points here when `CONFIG_RUST` is
//! enabled.  With `CONFIG_RUST=n` the original C bodies below the
//! `#else` stay the fallback, so a kernel without Rust support still
//! links.
//!
//! # Removal path
//!
//! The arch headers of x86, arm64 and s390 override
//! `__iowrite32_copy()` and `__iowrite64_copy()` with their own
//! inlines, so `lib/iomap_copy.c` keeps its `#ifndef` guards and this
//! module always builds the three `_rs` entry points; on the overriding
//! architectures the unused `_rs` symbols are dropped at link time.  The
//! consumers keep calling the same exported names in both states, so the
//! C shell in `lib/iomap_copy.c` stays until the exports move out of it.

use crate::bindings;

/// `__ioread32_copy()`, C ABI entry point.
///
/// # Safety
///
/// `to` must be a valid kernel memory pointer for `count * 4` bytes of
/// writes and `from` must be a valid `__iomem` pointer for `count`
/// 32-bit reads, exactly as C's `__ioread32_copy()` requires.  `from`
/// must be 32-bit aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __ioread32_copy_rs(
    to: *mut core::ffi::c_void,
    from: *const core::ffi::c_void,
    count: usize,
) {
    let mut dst = to.cast::<u32>();
    let mut src = from.cast::<u32>();
    // SAFETY: `from` is valid for `count` 32-bit reads per the contract
    // above, so the range `src..src.add(count)` is valid to step through.
    let end = unsafe { src.add(count) };
    while src < end {
        // SAFETY: `src` is within the valid range.  The read is performed
        // by the `__raw_readl` C helper, the same access the C body uses.
        let v = unsafe { bindings::__raw_readl(src.cast()) };
        // SAFETY: `dst` is a valid kernel memory pointer per the contract
        // above and stays inside the `count` 32-bit writes.
        unsafe { dst.write(v) };
        dst = unsafe { dst.add(1) };
        src = unsafe { src.add(1) };
    }
}

/// `__iowrite32_copy()`, C ABI entry point.
///
/// # Safety
///
/// `to` must be a valid `__iomem` pointer for `count` 32-bit writes
/// and `from` must be a valid kernel memory pointer for `count * 4`
/// bytes of reads, exactly as C's `__iowrite32_copy()` requires.  Both
/// pointers must be 32-bit aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __iowrite32_copy_rs(
    to: *mut core::ffi::c_void,
    from: *const core::ffi::c_void,
    count: usize,
) {
    let mut dst = to.cast::<u32>();
    let mut src = from.cast::<u32>();
    // SAFETY: `from` is valid for `count` 32-bit reads per the contract
    // above, so the range `src..src.add(count)` is valid to step through.
    let end = unsafe { src.add(count) };
    while src < end {
        // SAFETY: `src` points to valid kernel memory to read and `dst`
        // points to valid MMIO to write.  The write is performed by the
        // `__raw_writel` C helper, the same access the C body uses.
        unsafe { bindings::__raw_writel(src.read(), dst.cast()) };
        dst = unsafe { dst.add(1) };
        src = unsafe { src.add(1) };
    }
}

/// `__iowrite64_copy()`, C ABI entry point.
///
/// Only built on 64-bit kernels: the C body of `__iowrite64_copy()`
/// falls back to `__iowrite32_copy()` on 32-bit kernels, so no 64-bit
/// entry point is referenced there.
///
/// # Safety
///
/// `to` must be a valid `__iomem` pointer for `count` 64-bit writes
/// and `from` must be a valid kernel memory pointer for `count * 8`
/// bytes of reads, exactly as C's `__iowrite64_copy()` requires.  Both
/// pointers must be 64-bit aligned.
#[cfg(CONFIG_64BIT)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __iowrite64_copy_rs(
    to: *mut core::ffi::c_void,
    from: *const core::ffi::c_void,
    count: usize,
) {
    let mut dst = to.cast::<u64>();
    let mut src = from.cast::<u64>();
    // SAFETY: `from` is valid for `count` 64-bit reads per the contract
    // above, so the range `src..src.add(count)` is valid to step through.
    let end = unsafe { src.add(count) };
    while src < end {
        // SAFETY: `src` points to valid kernel memory to read and `dst`
        // points to valid MMIO to write.  The write is performed by the
        // `__raw_writeq` C helper, the same access the C body uses.
        unsafe { bindings::__raw_writeq(src.read(), dst.cast()) };
        dst = unsafe { dst.add(1) };
        src = unsafe { src.add(1) };
    }
}
