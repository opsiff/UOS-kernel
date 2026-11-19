// SPDX-License-Identifier: GPL-2.0

//! MMIO register read and write logging, mirror of `lib/trace_readwrite.c`.
//!
//! The four `log_*_mmio()` functions forward the generic MMIO accessors in
//! `include/asm-generic/io.h` to the `rwmmio_*` tracepoints.
//! `lib/trace_readwrite.c` keeps the `CREATE_TRACE_POINTS` definitions and
//! the `EXPORT_TRACEPOINT_SYMBOL_GPL()`s, and forwards the four
//! `log_*_mmio()` exports to the `_rs` entry points here when
//! `CONFIG_RUST` is enabled.  With `CONFIG_RUST=n` the original C bodies
//! below the `#else` stay the fallback, so a kernel without Rust support
//! still links.
//!
//! # Removal path
//!
//! The tracepoint definitions are macro generated and cannot move to Rust,
//! so `lib/trace_readwrite.c` stays as their carrier.  The MMIO accessor
//! call sites in `include/asm-generic/io.h` keep working because the C
//! shell keeps the `log_*_mmio()` symbol names and the exports.

use crate::declare_trace;

declare_trace! {
    /// `rwmmio_write`, the write-before tracepoint (include/trace/events/rwmmio.h).
    ///
    /// # Safety
    ///
    /// Always safe to call.
    unsafe fn rwmmio_write(
        caller: usize,
        caller0: usize,
        val: u64,
        width: u8,
        addr: *mut core::ffi::c_void,
    );

    /// `rwmmio_post_write`, the write-after tracepoint (include/trace/events/rwmmio.h).
    ///
    /// # Safety
    ///
    /// Always safe to call.
    unsafe fn rwmmio_post_write(
        caller: usize,
        caller0: usize,
        val: u64,
        width: u8,
        addr: *mut core::ffi::c_void,
    );

    /// `rwmmio_read`, the read-before tracepoint (include/trace/events/rwmmio.h).
    ///
    /// # Safety
    ///
    /// Always safe to call.
    unsafe fn rwmmio_read(
        caller: usize,
        caller0: usize,
        width: u8,
        addr: *const core::ffi::c_void,
    );

    /// `rwmmio_post_read`, the read-after tracepoint (include/trace/events/rwmmio.h).
    ///
    /// # Safety
    ///
    /// Always safe to call.
    unsafe fn rwmmio_post_read(
        caller: usize,
        caller0: usize,
        val: u64,
        width: u8,
        addr: *const core::ffi::c_void,
    );
}

/// `log_write_mmio()`, C ABI entry point.
///
/// # Safety
///
/// `addr` must be a valid `__iomem` pointer for an access of `width`
/// bytes.  The tracepoint only stores its numeric value, so this function
/// does not dereference it.
#[no_mangle]
pub unsafe extern "C" fn log_write_mmio_rs(
    val: u64,
    width: u8,
    addr: *mut core::ffi::c_void,
    caller_addr: usize,
    caller_addr0: usize,
) {
    // SAFETY: The tracepoint is always safe to call, matching the C
    // `trace_rwmmio_write()` inline in lib/trace_readwrite.c.
    unsafe { rwmmio_write(caller_addr, caller_addr0, val, width, addr) };
}

/// `log_post_write_mmio()`, C ABI entry point.
///
/// # Safety
///
/// `addr` must be a valid `__iomem` pointer for an access of `width`
/// bytes.  The tracepoint only stores its numeric value, so this function
/// does not dereference it.
#[no_mangle]
pub unsafe extern "C" fn log_post_write_mmio_rs(
    val: u64,
    width: u8,
    addr: *mut core::ffi::c_void,
    caller_addr: usize,
    caller_addr0: usize,
) {
    // SAFETY: The tracepoint is always safe to call, matching the C
    // `trace_rwmmio_post_write()` inline in lib/trace_readwrite.c.
    unsafe { rwmmio_post_write(caller_addr, caller_addr0, val, width, addr) };
}

/// `log_read_mmio()`, C ABI entry point.
///
/// # Safety
///
/// `addr` must be a valid `__iomem` pointer for an access of `width`
/// bytes.  The tracepoint only stores its numeric value, so this function
/// does not dereference it.
#[no_mangle]
pub unsafe extern "C" fn log_read_mmio_rs(
    width: u8,
    addr: *const core::ffi::c_void,
    caller_addr: usize,
    caller_addr0: usize,
) {
    // SAFETY: The tracepoint is always safe to call, matching the C
    // `trace_rwmmio_read()` inline in lib/trace_readwrite.c.
    unsafe { rwmmio_read(caller_addr, caller_addr0, width, addr) };
}

/// `log_post_read_mmio()`, C ABI entry point.
///
/// # Safety
///
/// `addr` must be a valid `__iomem` pointer for an access of `width`
/// bytes.  The tracepoint only stores its numeric value, so this function
/// does not dereference it.
#[no_mangle]
pub unsafe extern "C" fn log_post_read_mmio_rs(
    val: u64,
    width: u8,
    addr: *const core::ffi::c_void,
    caller_addr: usize,
    caller_addr0: usize,
) {
    // SAFETY: The tracepoint is always safe to call, matching the C
    // `trace_rwmmio_post_read()` inline in lib/trace_readwrite.c.
    unsafe { rwmmio_post_read(caller_addr, caller_addr0, val, width, addr) };
}
