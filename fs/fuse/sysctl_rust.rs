// SPDX-License-Identifier: GPL-2.0

//! `/proc/sys/fs/fuse` sysctls for the FUSE filesystem.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in
//! `fs/fuse/sysctl.c`. In that configuration the C file is built empty, so
//! the table below is the only registration of `max_pages_limit`,
//! `default_request_timeout` and `max_request_timeout`, and the functions
//! below are the only definitions of `fuse_sysctl_register()` and
//! `fuse_sysctl_unregister()`.

use core::ffi::{c_int, c_uint, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::str::{as_char_ptr_in_const_context, CStr};

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"fuse_sysctl\0";

/// Template for one `struct ctl_table` entry.
///
/// The C table leaves `.poll` and the remaining fields zero; this template
/// does the same, and `uint_sysctl()` fills in the seven fields the C table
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

/// Number of entries, the same as `ARRAY_SIZE(fuse_sysctl_table)` on the C side.
const TABLE_LEN: usize = 3;

/// The three entries registered below `/proc/sys/fs/fuse`.
///
/// `static mut` because the entries are written once by
/// `fuse_sysctl_register()`; the registration keeps the pointer for as long
/// as the fuse module is loaded, so the storage has to live just as long.
static mut FUSE_SYSCTL_TABLE: [bindings::ctl_table; TABLE_LEN] = [EMPTY_CTL_TABLE; TABLE_LEN];

/// `struct ctl_table_header *fuse_table_header` on the C side.
///
/// Kept across `fuse_sysctl_register()` and `fuse_sysctl_unregister()`
/// exactly like the C file scope variable.
static mut FUSE_TABLE_HEADER: *mut bindings::ctl_table_header = core::ptr::null_mut();

/// `static unsigned int sysctl_fuse_max_pages_limit` from the C file.
///
/// Bound by `fuse_init_out` max_pages, which is a u16.
static mut SYSCTL_FUSE_MAX_PAGES_LIMIT: c_uint = 65535;

/// `static unsigned int sysctl_fuse_req_timeout_limit` from the C file.
///
/// `fuse_init_out` request timeouts are u16, so this goes up to ~18 hours,
/// which is plenty for a timeout.
static mut SYSCTL_FUSE_REQ_TIMEOUT_LIMIT: c_uint = 65535;

// The three tunables are plain C globals owned by the rest of the fuse
// module: fuse_max_pages_limit is read in fs/fuse/inode.c:996, and
// fuse_default_req_timeout and fuse_max_req_timeout in fs/fuse/req_timeout.c,
// so the table must point at the real variables and not at Rust copies.
// Defined in fs/fuse/inode.c:38 and fs/fuse/req_timeout.c and declared in
// fs/fuse/fuse_i.h:61 and fs/fuse/sysctl.h; the extern block below repeats
// those declarations with the bindgen mapping (unsigned int -> c_uint)
// because the fs-private headers are not in the bindings allowlist and both
// the built-in and the module link resolve the symbols from the sibling C
// objects of the same fuse.o / fuse.ko.
unsafe extern "C" {
    static mut fuse_max_pages_limit: c_uint;
    static mut fuse_default_req_timeout: c_uint;
    static mut fuse_max_req_timeout: c_uint;
}

/// Builds one entry of the table; field for field the same as the C entry.
fn uint_sysctl(
    name: &'static CStr,
    data: *mut c_void,
    extra1: *mut c_void,
    extra2: *mut c_void,
    mode: bindings::umode_t,
) -> bindings::ctl_table {
    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(name),
        data,
        maxlen: core::mem::size_of::<c_uint>() as c_int,
        mode,
        proc_handler: Some(bindings::proc_douintvec_minmax),
        extra1,
        extra2,
        ..EMPTY_CTL_TABLE
    }
}

/// `fuse_sysctl_register()` from the C file.
///
/// Runs once from `fuse_fs_init()` when the module loads; returns 0 or
/// `-ENOMEM` like the C function. There is no already-registered guard here
/// because the C file has none, and the single call site in
/// fs/fuse/inode.c:2123 makes a repeated call impossible.
#[no_mangle]
extern "C" fn fuse_sysctl_register() -> c_int {
    // SAFETY: this is the only writer of `FUSE_SYSCTL_TABLE`, and it runs
    // from the module init path before anything can read `/proc/sys/fs/fuse`.
    // The table lives in static storage, so the pointer stays valid until the
    // module is unloaded. The three data pointers are the addresses of live C
    // globals, and the two extra bounds are the addresses of the file-scope
    // limits above and of the `sysctl_vals` entries behind the helpers, all
    // of which outlive the registration.
    unsafe {
        let table = &raw mut FUSE_SYSCTL_TABLE as *mut bindings::ctl_table;

        table.add(0).write(uint_sysctl(
            c_str!("max_pages_limit"),
            &raw mut fuse_max_pages_limit as *mut c_void,
            bindings::sysctl_one(),
            &raw mut SYSCTL_FUSE_MAX_PAGES_LIMIT as *mut c_void,
            0o644,
        ));
        table.add(1).write(uint_sysctl(
            c_str!("default_request_timeout"),
            &raw mut fuse_default_req_timeout as *mut c_void,
            bindings::sysctl_zero(),
            &raw mut SYSCTL_FUSE_REQ_TIMEOUT_LIMIT as *mut c_void,
            0o644,
        ));
        table.add(2).write(uint_sysctl(
            c_str!("max_request_timeout"),
            &raw mut fuse_max_req_timeout as *mut c_void,
            bindings::sysctl_zero(),
            &raw mut SYSCTL_FUSE_REQ_TIMEOUT_LIMIT as *mut c_void,
            0o644,
        ));

        // SAFETY: `table` is `FUSE_SYSCTL_TABLE` and `TABLE_LEN` matches the
        // number of initialized entries; the path and the table outlive the
        // registration because the header is unregistered from
        // `fuse_sysctl_unregister()` first.
        FUSE_TABLE_HEADER = bindings::register_sysctl_sz(
            as_char_ptr_in_const_context(c_str!("fs/fuse")),
            table,
            TABLE_LEN,
        );

        if FUSE_TABLE_HEADER.is_null() {
            return ENOMEM.to_errno();
        }

        // The C half prints nothing; the line below is the runtime proof that
        // the Rust path executed, so it is only printed when the registration
        // actually returned a header.
        pr_info!("registered /proc/sys/fs/fuse sysctls (Rust)\n");
    }

    0
}

/// `fuse_sysctl_unregister()` from the C file.
///
/// Runs from `fuse_fs_cleanup()` when the module unloads; there is no NULL
/// guard here because the C file has none and the only call site
/// (fs/fuse/inode.c:2141) runs after `fuse_sysctl_register()` returned 0.
#[no_mangle]
extern "C" fn fuse_sysctl_unregister() {
    // SAFETY: `FUSE_TABLE_HEADER` is only read and written by this file, and
    // `fuse_sysctl_register()` and `fuse_sysctl_unregister()` run on the
    // module init/exit path where no concurrent access exists. The pointer
    // was returned by `register_sysctl_sz()` and has not been unregistered
    // yet: the init error path after a failed register (the `out4` label in
    // fs/fuse/inode.c) does not call this function, and `fuse_fs_cleanup()`
    // only runs after a successful init.
    unsafe {
        bindings::unregister_sysctl_table(FUSE_TABLE_HEADER);
        FUSE_TABLE_HEADER = core::ptr::null_mut();
    }
}
