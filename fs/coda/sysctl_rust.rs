// SPDX-License-Identifier: GPL-2.0

//! `/proc/sys/coda` sysctls for the Coda filesystem.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in
//! `fs/coda/sysctl.c`. In that configuration the C file is built empty, so
//! the table below is the only registration of `timeout`, `hard` and
//! `fake_statfs`, and the functions below are the only definitions of
//! `coda_sysctl_init()` and `coda_sysctl_clean()`.

use core::ffi::{c_int, c_ulong, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::str::{as_char_ptr_in_const_context, CStr};

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"coda_sysctl\0";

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

/// Number of entries, the same as `ARRAY_SIZE(coda_table)` on the C side.
const TABLE_LEN: usize = 3;

/// The three entries registered below `/proc/sys/coda`.
///
/// `static mut` because the entries are written once by
/// `coda_sysctl_init()`; the registration keeps the pointer for as long as
/// the coda module is loaded, so the storage has to live just as long.
static mut CODA_TABLE: [bindings::ctl_table; TABLE_LEN] = [EMPTY_CTL_TABLE; TABLE_LEN];

/// `struct ctl_table_header *fs_table_header` on the C side.
///
/// Kept across `coda_sysctl_init()` and `coda_sysctl_clean()` exactly like
/// the C file scope variable, so a second init call before the matching clean
/// does not register the table twice.
static mut FS_TABLE_HEADER: *mut bindings::ctl_table_header = core::ptr::null_mut();

// The three tunables are plain C globals owned by the rest of the coda
// module: coda_timeout is read in fs/coda/upcall.c:655 and coda_hard in
// fs/coda/upcall.c:644, so the table must point at the real variables and
// not at Rust copies. coda_fake_statfs (fs/coda/coda_linux.c:25) has no
// in-tree reader, but it is still the same C global, so the /proc entry
// keeps the exact same storage. Defined in fs/coda/psdev.c:47-48 and
// fs/coda/coda_linux.c:25 and declared in fs/coda/coda_int.h:9-11; the
// extern block below repeats those declarations with the bindgen mapping
// (unsigned long -> c_ulong, int -> c_int) because coda_int.h is not in
// the bindings allowlist and both the built-in and the module link resolve
// the symbols from the sibling C objects of the same coda.o / coda.ko.
unsafe extern "C" {
    static mut coda_timeout: c_ulong;
    static mut coda_hard: c_int;
    static mut coda_fake_statfs: c_int;
}

/// Builds one entry of the table; field for field the same as the C entry.
fn int_sysctl(
    name: &'static CStr,
    data: *mut c_void,
    mode: bindings::umode_t,
) -> bindings::ctl_table {
    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(name),
        data,
        maxlen: core::mem::size_of::<c_int>() as c_int,
        mode,
        proc_handler: Some(bindings::proc_dointvec),
        ..EMPTY_CTL_TABLE
    }
}

/// `coda_sysctl_init()` from the C file.
///
/// Runs once from `init_coda_psdev()` when the module loads; the guard is
/// the same one the C file uses, so a repeated call never registers a second
/// table.
#[no_mangle]
extern "C" fn coda_sysctl_init() {
    // SAFETY: this is the only writer of `CODA_TABLE`, and it runs from the
    // module init path before anything can read `/proc/sys/coda`. The table
    // lives in static storage, so the pointer is valid until the module is
    // unloaded. The three data pointers are the addresses of live C globals.
    unsafe {
        let table = &raw mut CODA_TABLE as *mut bindings::ctl_table;

        table.add(0).write(int_sysctl(
            c_str!("timeout"),
            &raw mut coda_timeout as *mut c_void,
            0o644,
        ));
        table.add(1).write(int_sysctl(
            c_str!("hard"),
            &raw mut coda_hard as *mut c_void,
            0o644,
        ));
        table.add(2).write(int_sysctl(
            c_str!("fake_statfs"),
            &raw mut coda_fake_statfs as *mut c_void,
            0o600,
        ));

        if FS_TABLE_HEADER.is_null() {
            // SAFETY: `table` is `CODA_TABLE` and `TABLE_LEN` matches the
            // number of initialized entries; the path and table outlive the
            // registration because the header is unregistered from
            // `coda_sysctl_clean()` first.
            FS_TABLE_HEADER = bindings::register_sysctl_sz(
                as_char_ptr_in_const_context(c_str!("coda")),
                table,
                TABLE_LEN,
            );

            // The C half prints nothing in either case; the line below is the
            // runtime proof that the Rust path executed, so it is only printed
            // when the registration actually returned a header.
            if !FS_TABLE_HEADER.is_null() {
                pr_info!("registered /proc/sys/coda sysctls (Rust)\n");
            }
        }
    }
}

/// `coda_sysctl_clean()` from the C file.
///
/// Runs from `exit_coda()` and from the `init_coda()` error path; the
/// guard mirrors the C one, so the double call on the init error path is a
/// no-op the second time.
#[no_mangle]
extern "C" fn coda_sysctl_clean() {
    // SAFETY: `FS_TABLE_HEADER` is only read and written by this file, and
    // `coda_sysctl_init()` and `coda_sysctl_clean()` run on the module
    // init/exit path where no concurrent access exists. The pointer was
    // returned by `register_sysctl_sz()` and has not been unregistered yet.
    unsafe {
        if !FS_TABLE_HEADER.is_null() {
            bindings::unregister_sysctl_table(FS_TABLE_HEADER);
            FS_TABLE_HEADER = core::ptr::null_mut();
        }
    }
}
