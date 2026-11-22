// SPDX-License-Identifier: GPL-2.0

//! `/proc/sys/fs/xfs` sysctls for the XFS filesystem.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in
//! `fs/xfs/xfs_sysctl.c`. In that configuration the C file is built empty,
//! so the table below is the only registration of the XFS tunables and the
//! functions below are the only definitions of `xfs_sysctl_register()` and
//! `xfs_sysctl_unregister()`.
//!
//! The C implementation is compiled unchanged when `CONFIG_RUST=n`. The
//! unit is only built at all when `CONFIG_SYSCTL=y`
//! (`xfs-$(CONFIG_SYSCTL)` in `fs/xfs/Makefile`), and `CONFIG_SYSCTL`
//! depends on `CONFIG_PROC_FS` (fs/proc/Kconfig:85), so whenever this file
//! is compiled the two custom proc handlers below and the `stats_clear`
//! entry they serve are compiled with it, exactly like the
//! `#ifdef CONFIG_PROC_FS` regions of the C file.

#![cfg(CONFIG_SYSCTL)]

use core::ffi::{c_int, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::str::{as_char_ptr_in_const_context, CStr};

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"xfs_sysctl\0";

/// `xfs_sysctl_val_t` from fs/xfs/xfs_sysctl.h:13-16 (`min`, `val`, `max`).
///
/// `xfs_params` is a C global that every other part of XFS reads
/// (fs/xfs/xfs_globals.c:13); this mirror exists so the table below can take
/// the addresses of the real fields. The xfs headers never reach bindgen, so
/// the type is re-engraved here with the bindgen mapping (`int` to
/// `c_int`).
#[repr(C)]
struct XfsSysctlVal {
    min: c_int,
    val: c_int,
    max: c_int,
}

/// `xfs_param_t` from fs/xfs/xfs_sysctl.h:18-31; the field order is
/// load-bearing, so it is re-engraved field for field.
#[repr(C)]
struct XfsParam {
    panic_mask: XfsSysctlVal,
    error_level: XfsSysctlVal,
    syncd_timer: XfsSysctlVal,
    stats_clear: XfsSysctlVal,
    inherit_sync: XfsSysctlVal,
    inherit_nodump: XfsSysctlVal,
    inherit_noatim: XfsSysctlVal,
    inherit_nosym: XfsSysctlVal,
    rotorstep: XfsSysctlVal,
    inherit_nodfrg: XfsSysctlVal,
    fstrm_timer: XfsSysctlVal,
    blockgc_timer: XfsSysctlVal,
}

/// `struct xstats` from fs/xfs/xfs_platform.h:161-164, truncated to the
/// only field this unit touches. `xs_stats` is the first member, so its
/// address is the address of the `xfsstats` symbol itself
/// (fs/xfs/xfs_stats.c:8); the percpu statistics array behind the pointer
/// stays opaque to this unit.
#[repr(C)]
struct Xstats {
    xs_stats: *mut c_void,
}

// The symbols below are C globals and one C function owned by the rest of the
// xfs module: `xfs_params` is defined in fs/xfs/xfs_globals.c:13 and
// declared in fs/xfs/xfs_sysctl.h:33, `xfsstats` in fs/xfs/xfs_stats.c:8
// and declared in fs/xfs/xfs_platform.h:166, and `xfs_stats_clearall()` in
// fs/xfs/xfs_stats.c:101 and declared in fs/xfs/xfs_stats.h:172. None of the
// xfs headers is in the bindings allowlist, so the declarations are repeated
// here; the object is linked into the same xfs.o / xfs.ko as the C objects
// that define them, so the symbols resolve in both the built-in and the
// module configuration.
unsafe extern "C" {
    #[link_name = "xfs_params"]
    static mut XFS_PARAMS: XfsParam;

    #[link_name = "xfsstats"]
    static mut XFSSTATS: Xstats;

    fn xfs_stats_clearall(stats: *mut c_void);
}

/// `XFS_PTAG_LOGRES` from fs/xfs/xfs_error.h:69 (`1u << 1`).
#[cfg(CONFIG_XFS_DEBUG = "y")]
const XFS_PTAG_LOGRES: c_int = 1 << 1;

/// `XFS_PTAG_SHUTDOWN_CORRUPT` from fs/xfs/xfs_error.h:72 (`1u << 4`).
#[cfg(CONFIG_XFS_DEBUG = "y")]
const XFS_PTAG_SHUTDOWN_CORRUPT: c_int = 1 << 4;

/// Template for one `struct ctl_table` entry.
///
/// The C table leaves `.poll` and the remaining fields zero; this template
/// does the same, and `sysctl_entry()` fills in the seven fields the C
/// entries set.
const EMPTY_CTL_TABLE: bindings::ctl_table = bindings::ctl_table {
    procname: core::ptr::null(),
    data: core::ptr::null_mut(),
    maxlen: 0,
    mode: 0,
    proc_handler: None,
    poll: core::ptr::null_mut(),
    extra1: core::ptr::null_mut(),
    extra2: core::ptr::null_mut(),
};

/// Number of entries, the same as `ARRAY_SIZE(xfs_table)` on the C side
/// (12 with `CONFIG_PROC_FS=y`, 11 without).
#[cfg(CONFIG_PROC_FS = "y")]
const TABLE_LEN: usize = 12;
#[cfg(not(CONFIG_PROC_FS = "y"))]
const TABLE_LEN: usize = 11;

/// The entries registered below `/proc/sys/fs/xfs`.
///
/// `static mut` because the entries are written once by
/// `xfs_sysctl_register()`; the registration keeps the pointer for as long
/// as the xfs module is loaded, so the storage has to live just as long.
static mut XFS_TABLE: [bindings::ctl_table; TABLE_LEN] = [EMPTY_CTL_TABLE; TABLE_LEN];

/// `struct ctl_table_header *xfs_table_header` on the C side
/// (fs/xfs/xfs_sysctl.c:9).
static mut XFS_TABLE_HEADER: *mut bindings::ctl_table_header = core::ptr::null_mut();

/// Builds one entry of the table; field for field the same as the C entries
/// (procname, data, maxlen, mode, proc_handler, extra1, extra2).
fn sysctl_entry(
    name: &'static CStr,
    data: *mut c_void,
    min: *mut c_void,
    max: *mut c_void,
    handler: bindings::proc_handler,
) -> bindings::ctl_table {
    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(name),
        data,
        maxlen: core::mem::size_of::<c_int>() as c_int,
        mode: 0o644,
        proc_handler: handler,
        extra1: min,
        extra2: max,
        ..EMPTY_CTL_TABLE
    }
}

/// `xfs_stats_clear_proc_handler()` from the C file
/// (fs/xfs/xfs_sysctl.c:13-28).
///
/// Runs `proc_dointvec_minmax` first, then, on a successful write of a
/// nonzero value, clears all the global statistics and resets the
/// `stats_clear` trigger to zero.
#[cfg(CONFIG_PROC_FS = "y")]
unsafe extern "C" fn xfs_stats_clear_proc_handler(
    ctl: *const bindings::ctl_table,
    write: c_int,
    buffer: *mut c_void,
    lenp: *mut usize,
    ppos: *mut bindings::loff_t,
) -> c_int {
    // SAFETY: `ctl`, `buffer`, `lenp` and `ppos` are the arguments the
    // sysctl core passes to the handler it invoked; `proc_dointvec_minmax`
    // is called with exactly them, mirroring the C handler.
    let ret = unsafe { bindings::proc_dointvec_minmax(ctl, write, buffer, lenp, ppos) };

    if ret == 0 && write != 0 {
        // SAFETY: `ctl->data` is `&xfs_params.stats_clear.val` (the table
        // entry below sets it), an `int` the sysctl core has just parsed,
        // so the pointer is valid for read.
        let valp = unsafe { (*ctl).data as *mut c_int };
        if unsafe { *valp } != 0 {
            // SAFETY: `XFSSTATS.xs_stats` is the percpu statistics array of
            // the live `xfsstats` global, assigned by `init_xfs_fs()`
            // (fs/xfs/xfs_super.c:2689, after the registration at :2675). The
            // call happens through the same registered table and at the same
            // times as the C half, so the pointer carries exactly the
            // lifetime the C baseline relies on; the Rust code makes no
            // additional or earlier call.
            unsafe {
                let xs_stats = (*core::ptr::addr_of_mut!(XFSSTATS)).xs_stats;
                xfs_stats_clearall(xs_stats);
            }
            // C: `xfs_stats_clear = 0`, i.e. reset the trigger that the
            // macro (fs/xfs/xfs_platform.h:108) aliases to this very field.
            // SAFETY: `xfs_params` is a live C global; the field is the
            // same storage the handler was invoked on, valid for write.
            unsafe {
                (*core::ptr::addr_of_mut!(XFS_PARAMS)).stats_clear.val = 0;
            }
        }
    }

    ret
}

/// `xfs_panic_mask_proc_handler()` from the C file
/// (fs/xfs/xfs_sysctl.c:33-50).
///
/// Runs `proc_dointvec_minmax` first, then, on a successful write, stores
/// the parsed value into `xfs_panic_mask`; debug builds additionally force
/// the shutdown-corrupt and logres tags into the mask.
#[cfg(CONFIG_PROC_FS = "y")]
unsafe extern "C" fn xfs_panic_mask_proc_handler(
    ctl: *const bindings::ctl_table,
    write: c_int,
    buffer: *mut c_void,
    lenp: *mut usize,
    ppos: *mut bindings::loff_t,
) -> c_int {
    // SAFETY: as in `xfs_stats_clear_proc_handler`.
    let ret = unsafe { bindings::proc_dointvec_minmax(ctl, write, buffer, lenp, ppos) };

    if ret == 0 && write != 0 {
        // SAFETY: `ctl->data` is `&xfs_params.panic_mask.val` (the table
        // entry below sets it), an `int` the sysctl core has just parsed,
        // so the pointer is valid for read.
        let valp = unsafe { (*ctl).data as *mut c_int };

        // SAFETY: `xfs_params` is a live C global. The first store is
        // `xfs_panic_mask = *valp` (fs/xfs/xfs_sysctl.c:44): the macro
        // (fs/xfs/xfs_platform.h:105) aliases `xfs_params.panic_mask.val`,
        // the very storage `valp` points at, so it is a self-store kept
        // literal so the debug branch below reads the same value the C code
        // does. The debug store mirrors the C
        // `xfs_panic_mask |= (XFS_PTAG_SHUTDOWN_CORRUPT | XFS_PTAG_LOGRES)`
        // (fs/xfs/xfs_sysctl.c:45-47).
        unsafe {
            let params = core::ptr::addr_of_mut!(XFS_PARAMS);
            (*params).panic_mask.val = *valp;

            #[cfg(CONFIG_XFS_DEBUG = "y")]
            {
                (*params).panic_mask.val |= XFS_PTAG_SHUTDOWN_CORRUPT | XFS_PTAG_LOGRES;
            }
        }
    }

    ret
}

/// `xfs_sysctl_register()` from the C file (fs/xfs/xfs_sysctl.c:185-191).
///
/// Runs from `init_xfs_fs()` (fs/xfs/xfs_super.c:2675). The C code has no
/// double-registration guard, so this one has none either: it always
/// registers and overwrites the saved header, exactly like the C file.
#[no_mangle]
extern "C" fn xfs_sysctl_register() -> c_int {
    // SAFETY: this is the only writer of `XFS_TABLE`, and it runs from the
    // module init path before the filesystem is registered, so nothing can
    // read the entries while they are written. The table lives in static
    // storage, so the pointer stays valid until the module is unloaded.
    // Every `data` and `extra` pointer is the address of a field of the
    // live `xfs_params` global.
    unsafe {
        let table = core::ptr::addr_of_mut!(XFS_TABLE).cast::<bindings::ctl_table>();
        let params = core::ptr::addr_of_mut!(XFS_PARAMS);

        table.add(0).write(sysctl_entry(
            c_str!("panic_mask"),
            core::ptr::addr_of_mut!((*params).panic_mask.val).cast(),
            core::ptr::addr_of_mut!((*params).panic_mask.min).cast(),
            core::ptr::addr_of_mut!((*params).panic_mask.max).cast(),
            Some(xfs_panic_mask_proc_handler),
        ));
        table.add(1).write(sysctl_entry(
            c_str!("error_level"),
            core::ptr::addr_of_mut!((*params).error_level.val).cast(),
            core::ptr::addr_of_mut!((*params).error_level.min).cast(),
            core::ptr::addr_of_mut!((*params).error_level.max).cast(),
            Some(bindings::proc_dointvec_minmax),
        ));
        table.add(2).write(sysctl_entry(
            c_str!("xfssyncd_centisecs"),
            core::ptr::addr_of_mut!((*params).syncd_timer.val).cast(),
            core::ptr::addr_of_mut!((*params).syncd_timer.min).cast(),
            core::ptr::addr_of_mut!((*params).syncd_timer.max).cast(),
            Some(bindings::proc_dointvec_minmax),
        ));
        table.add(3).write(sysctl_entry(
            c_str!("inherit_sync"),
            core::ptr::addr_of_mut!((*params).inherit_sync.val).cast(),
            core::ptr::addr_of_mut!((*params).inherit_sync.min).cast(),
            core::ptr::addr_of_mut!((*params).inherit_sync.max).cast(),
            Some(bindings::proc_dointvec_minmax),
        ));
        table.add(4).write(sysctl_entry(
            c_str!("inherit_nodump"),
            core::ptr::addr_of_mut!((*params).inherit_nodump.val).cast(),
            core::ptr::addr_of_mut!((*params).inherit_nodump.min).cast(),
            core::ptr::addr_of_mut!((*params).inherit_nodump.max).cast(),
            Some(bindings::proc_dointvec_minmax),
        ));
        table.add(5).write(sysctl_entry(
            c_str!("inherit_noatime"),
            core::ptr::addr_of_mut!((*params).inherit_noatim.val).cast(),
            core::ptr::addr_of_mut!((*params).inherit_noatim.min).cast(),
            core::ptr::addr_of_mut!((*params).inherit_noatim.max).cast(),
            Some(bindings::proc_dointvec_minmax),
        ));
        table.add(6).write(sysctl_entry(
            c_str!("inherit_nosymlinks"),
            core::ptr::addr_of_mut!((*params).inherit_nosym.val).cast(),
            core::ptr::addr_of_mut!((*params).inherit_nosym.min).cast(),
            core::ptr::addr_of_mut!((*params).inherit_nosym.max).cast(),
            Some(bindings::proc_dointvec_minmax),
        ));
        table.add(7).write(sysctl_entry(
            c_str!("rotorstep"),
            core::ptr::addr_of_mut!((*params).rotorstep.val).cast(),
            core::ptr::addr_of_mut!((*params).rotorstep.min).cast(),
            core::ptr::addr_of_mut!((*params).rotorstep.max).cast(),
            Some(bindings::proc_dointvec_minmax),
        ));
        table.add(8).write(sysctl_entry(
            c_str!("inherit_nodefrag"),
            core::ptr::addr_of_mut!((*params).inherit_nodfrg.val).cast(),
            core::ptr::addr_of_mut!((*params).inherit_nodfrg.min).cast(),
            core::ptr::addr_of_mut!((*params).inherit_nodfrg.max).cast(),
            Some(bindings::proc_dointvec_minmax),
        ));
        table.add(9).write(sysctl_entry(
            c_str!("filestream_centisecs"),
            core::ptr::addr_of_mut!((*params).fstrm_timer.val).cast(),
            core::ptr::addr_of_mut!((*params).fstrm_timer.min).cast(),
            core::ptr::addr_of_mut!((*params).fstrm_timer.max).cast(),
            Some(bindings::proc_dointvec_minmax),
        ));
        table.add(10).write(sysctl_entry(
            c_str!("speculative_prealloc_lifetime"),
            core::ptr::addr_of_mut!((*params).blockgc_timer.val).cast(),
            core::ptr::addr_of_mut!((*params).blockgc_timer.min).cast(),
            core::ptr::addr_of_mut!((*params).blockgc_timer.max).cast(),
            Some(bindings::proc_dointvec_minmax),
        ));
        #[cfg(CONFIG_PROC_FS = "y")]
        table.add(11).write(sysctl_entry(
            c_str!("stats_clear"),
            core::ptr::addr_of_mut!((*params).stats_clear.val).cast(),
            core::ptr::addr_of_mut!((*params).stats_clear.min).cast(),
            core::ptr::addr_of_mut!((*params).stats_clear.max).cast(),
            Some(xfs_stats_clear_proc_handler),
        ));

        // C: `register_sysctl("fs/xfs", xfs_table)`; the macro expands to
        // `register_sysctl_sz(path, table, ARRAY_SIZE(table))`
        // (include/linux/sysctl.h:296-297), so the sized call with TABLE_LEN
        // is the exact mirror.
        XFS_TABLE_HEADER = bindings::register_sysctl_sz(
            as_char_ptr_in_const_context(c_str!("fs/xfs")),
            table.cast_const(),
            TABLE_LEN,
        );

        if XFS_TABLE_HEADER.is_null() {
            // C: `return -ENOMEM;` (fs/xfs/xfs_sysctl.c:189).
            -(bindings::ENOMEM as c_int)
        } else {
            // The C half prints nothing in either case; this line is the
            // runtime proof that the Rust path executed, so it is only
            // printed when the registration actually returned a header.
            pr_info!("registered /proc/sys/fs/xfs sysctls (Rust)\n");
            0
        }
    }
}

/// `xfs_sysctl_unregister()` from the C file (fs/xfs/xfs_sysctl.c:194-197).
///
/// Runs from `exit_xfs_fs()` and from the `init_xfs_fs()` error path
/// (fs/xfs/xfs_super.c:2736, 2762). The C code has no NULL guard, so this
/// one has none either: the pointer is passed through exactly like the C
/// file, and `unregister_sysctl_table()` accepts NULL for the
/// register-failed case (fs/proc/proc_sysctl.c:1540-1541).
#[no_mangle]
extern "C" fn xfs_sysctl_unregister() {
    // SAFETY: `XFS_TABLE_HEADER` is only read and written by this file, and
    // the register/unregister pair runs on the module init/exit path where
    // no concurrent access exists. The pointer was returned by
    // `register_sysctl_sz()` and has not been unregistered yet, or is NULL
    // after a failed registration, which the callee accepts
    // (fs/proc/proc_sysctl.c:1540-1541).
    unsafe {
        bindings::unregister_sysctl_table(XFS_TABLE_HEADER);
    }
}
