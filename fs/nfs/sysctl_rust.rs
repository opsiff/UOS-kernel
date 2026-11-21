// SPDX-License-Identifier: GPL-2.0

//! `/proc/sys/fs/nfs` sysctls for the NFS client.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in
//! `fs/nfs/sysctl.c`. In that configuration the C file is built empty, so
//! the table below is the only registration of `nfs_mountpoint_timeout` and
//! `nfs_congestion_kb`, and the functions below are the only definitions of
//! `nfs_register_sysctl()` and `nfs_unregister_sysctl()`.

use core::ffi::{c_int, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::str::{as_char_ptr_in_const_context, CStr};

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"nfs_sysctl\0";

/// Template for one `struct ctl_table` entry.
///
/// The C table leaves `.poll` and the remaining fields zero; this template
/// does the same, and `int_sysctl()` fills in the five fields the C table
/// sets.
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

/// Number of entries, the same as `ARRAY_SIZE(nfs_cb_sysctls)` on the C side.
const TABLE_LEN: usize = 2;

/// The two entries registered below `/proc/sys/fs/nfs`.
///
/// `static mut` because the entries are written once by
/// `nfs_register_sysctl()`; the registration keeps the pointer for as long as
/// the nfs module is loaded, so the storage has to live just as long.
static mut NFS_CB_SYSCTLS: [bindings::ctl_table; TABLE_LEN] = [EMPTY_CTL_TABLE; TABLE_LEN];

/// `struct ctl_table_header *nfs_callback_sysctl_table` on the C side.
///
/// Kept across `nfs_register_sysctl()` and `nfs_unregister_sysctl()` exactly
/// like the C file scope variable. The C body has no double-register guard, so
/// this mirror has none either; `register_nfs_fs()` (fs/nfs/super.c:132) runs
/// the register once on the init path.
static mut NFS_CALLBACK_SYSCTL_TABLE: *mut bindings::ctl_table_header = core::ptr::null_mut();

// The two tunables are plain C globals owned by the rest of the nfs module:
// nfs_mountpoint_expiry_timeout is read with READ_ONCE() in
// fs/nfs/namespace.c:153 and fs/nfs/namespace.c:261, and nfs_congestion_kb is
// read through NFS_CONGESTION_ON_THRESH in fs/nfs/write.c:282, so the table
// must point at the real variables and not at Rust copies. Defined in
// fs/nfs/namespace.c:30 and fs/nfs/write.c:280 and declared in
// include/linux/nfs_fs.h:604 and include/linux/nfs_fs.h:615; the extern block
// below repeats those declarations with the bindgen mapping (int -> c_int)
// because linux/nfs_fs.h is not in the bindings allowlist and both the
// built-in and the module link resolve the symbols from the sibling C objects
// of the same nfs.o / nfs.ko.
unsafe extern "C" {
    static mut nfs_mountpoint_expiry_timeout: c_int;
    static mut nfs_congestion_kb: c_int;
}

/// Builds one entry of the table; field for field the same as the C entry.
///
/// The C table sets exactly these five fields, and `.poll` and the remaining
/// fields stay zero through `EMPTY_CTL_TABLE`.
fn int_sysctl(
    name: &'static CStr,
    data: *mut c_void,
    mode: bindings::umode_t,
    proc_handler: bindings::proc_handler,
) -> bindings::ctl_table {
    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(name),
        data,
        maxlen: core::mem::size_of::<c_int>() as c_int,
        mode,
        proc_handler,
        ..EMPTY_CTL_TABLE
    }
}

/// `nfs_register_sysctl()` from the C file.
///
/// Runs once from `register_nfs_fs()` (fs/nfs/super.c:132) when the module
/// loads or the built-in init path runs; returns 0 or `-ENOMEM` exactly like
/// the C implementation.
#[unsafe(no_mangle)]
extern "C" fn nfs_register_sysctl() -> c_int {
    // SAFETY: this is the only writer of `NFS_CB_SYSCTLS` and it runs from the
    // module init path before anything can read `/proc/sys/fs/nfs`. The table
    // lives in static storage, so the pointer is valid until the module is
    // unloaded. The two data pointers are the addresses of live C globals.
    unsafe {
        let table = &raw mut NFS_CB_SYSCTLS as *mut bindings::ctl_table;

        table.add(0).write(int_sysctl(
            c_str!("nfs_mountpoint_timeout"),
            &raw mut nfs_mountpoint_expiry_timeout as *mut c_void,
            0o644,
            Some(bindings::proc_dointvec_jiffies),
        ));
        table.add(1).write(int_sysctl(
            c_str!("nfs_congestion_kb"),
            &raw mut nfs_congestion_kb as *mut c_void,
            0o644,
            Some(bindings::proc_dointvec),
        ));

        // SAFETY: `table` is `NFS_CB_SYSCTLS` and `TABLE_LEN` matches the
        // number of initialized entries; the path and table outlive the
        // registration because the header is unregistered from
        // `nfs_unregister_sysctl()` first.
        NFS_CALLBACK_SYSCTL_TABLE = bindings::register_sysctl_sz(
            as_char_ptr_in_const_context(c_str!("fs/nfs")),
            table,
            TABLE_LEN,
        );

        if NFS_CALLBACK_SYSCTL_TABLE.is_null() {
            return ENOMEM.to_errno();
        }

        // The C half prints nothing in either case; the line below is the
        // runtime proof that the Rust path executed, so it is only printed
        // when the registration actually returned a header.
        pr_info!("registered /proc/sys/fs/nfs sysctls (Rust)\n");

        0
    }
}

/// `nfs_unregister_sysctl()` from the C file.
///
/// Runs from `unregister_nfs_fs()` and from the `register_nfs_fs()` error
/// path (fs/nfs/super.c:164 and fs/nfs/super.c:149). The C body calls
/// `unregister_sysctl_table()` unconditionally, and the call sites only reach
/// it after a successful registration, so this mirror keeps the same
/// unconditional shape.
#[unsafe(no_mangle)]
extern "C" fn nfs_unregister_sysctl() {
    // SAFETY: `NFS_CALLBACK_SYSCTL_TABLE` is only read and written by this
    // file, and the register and unregister run on the module init/exit path
    // where no concurrent access exists. The pointer was returned by
    // `register_sysctl_sz()` and has not been unregistered yet, and a NULL
    // pointer returns early inside `unregister_sysctl_table()`
    // (fs/proc/proc_sysctl.c:1540-1541), so the unconditional call mirrors the
    // C body exactly.
    unsafe {
        bindings::unregister_sysctl_table(NFS_CALLBACK_SYSCTL_TABLE);
        NFS_CALLBACK_SYSCTL_TABLE = core::ptr::null_mut();
    }
}
