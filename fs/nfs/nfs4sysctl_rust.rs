// SPDX-License-Identifier: GPL-2.0

//! `/proc/sys/fs/nfs` sysctls for the NFSv4 client.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in
//! `fs/nfs/nfs4sysctl.c`. In that configuration the C file is built empty,
//! so the table below is the only registration of `nfs_callback_tcpport`
//! and `idmap_cache_timeout`, and the functions below are the only
//! definitions of `nfs4_register_sysctl()` and `nfs4_unregister_sysctl()`.

use core::ffi::{c_int, c_uint, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::str::{as_char_ptr_in_const_context, CStr};

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"nfs4_sysctl\0";

/// Template for one `struct ctl_table` entry.
///
/// The C table leaves `.poll` and the remaining fields zero; this template
/// does the same, and the two builders below fill in the fields the C table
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

/// Number of entries, the same as `ARRAY_SIZE(nfs4_cb_sysctls)` on the C side.
const TABLE_LEN: usize = 2;

/// The two entries registered below `/proc/sys/fs/nfs`.
///
/// `static mut` because the entries are written once by
/// `nfs4_register_sysctl()`; the registration keeps the pointer for as long
/// as the nfsv4 module is loaded, so the storage has to live just as long.
static mut NFS4_CB_SYSCTLS: [bindings::ctl_table; TABLE_LEN] = [EMPTY_CTL_TABLE; TABLE_LEN];

/// `struct ctl_table_header *nfs4_callback_sysctl_table` on the C side.
///
/// Kept across `nfs4_register_sysctl()` and `nfs4_unregister_sysctl()`
/// exactly like the C file scope variable.
static mut NFS4_CALLBACK_SYSCTL_TABLE: *mut bindings::ctl_table_header = core::ptr::null_mut();

/// `nfs_set_port_min` from the C file, the `extra1` bound of the
/// `nfs_callback_tcpport` entry. The C variable is file-static, so under
/// `CONFIG_RUST=y` this is the only copy, with the same value.
static NFS_SET_PORT_MIN: c_int = 0;

/// `nfs_set_port_max` from the C file, the `extra2` bound of the
/// `nfs_callback_tcpport` entry. Same reasoning as `NFS_SET_PORT_MIN`.
static NFS_SET_PORT_MAX: c_int = 65535;

// The two tunables are plain C globals owned by the rest of the nfs module:
// nfs_callback_set_tcpport is read in fs/nfs/callback.c:48 and :57
// (svc_xprt_create port arguments) and nfs_idmap_cache_timeout in
// fs/nfs/nfs4idmap.c:698 (key_set_timeout), so the table must point at the
// real variables and not at Rust copies. Both are defined in
// fs/nfs/super.c:1362 and :1365 and declared in fs/nfs/callback.h:201 and
// fs/nfs/nfs4idmap.h:67; the extern block below repeats those declarations
// with the bindgen mapping (unsigned int -> c_uint) because the private nfs
// headers are not in the bindings allowlist and the link resolves the
// symbols from nfs.o / nfs.ko, which both the built-in and the module
// configuration build.
unsafe extern "C" {
    static mut nfs_callback_set_tcpport: c_uint;
    static mut nfs_idmap_cache_timeout: c_uint;
}

/// Builds the `nfs_callback_tcpport` entry; field for field the same as the
/// C entry, including the min/max bounds that `proc_dointvec_minmax` reads
/// through `extra1` and `extra2`.
fn callback_tcpport_sysctl(name: &'static CStr, data: *mut c_void) -> bindings::ctl_table {
    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(name),
        data,
        maxlen: core::mem::size_of::<c_int>() as c_int,
        mode: 0o644,
        proc_handler: Some(bindings::proc_dointvec_minmax),
        // `.cast_mut()` is the kernel-side spelling of the C cast
        // `(int *)&nfs_set_port_min`: proc_dointvec_minmax only reads the
        // bounds, but the table stores a mutable pointer, exactly like the
        // C table does.
        extra1: (&raw const NFS_SET_PORT_MIN).cast_mut().cast(),
        extra2: (&raw const NFS_SET_PORT_MAX).cast_mut().cast(),
        ..EMPTY_CTL_TABLE
    }
}

/// Builds the `idmap_cache_timeout` entry; field for field the same as the
/// C entry.
fn idmap_timeout_sysctl(name: &'static CStr, data: *mut c_void) -> bindings::ctl_table {
    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(name),
        data,
        maxlen: core::mem::size_of::<c_int>() as c_int,
        mode: 0o644,
        proc_handler: Some(bindings::proc_dointvec),
        ..EMPTY_CTL_TABLE
    }
}

/// `nfs4_register_sysctl()` from the C file.
///
/// Runs once from `init_nfs_v4()` (fs/nfs/nfs4super.c:281) when the module
/// loads; returns the same 0 / -ENOMEM values the C function does.
#[no_mangle]
extern "C" fn nfs4_register_sysctl() -> c_int {
    // SAFETY: this is the only writer of `NFS4_CB_SYSCTLS`, and it runs from
    // the module init path before anything can read `/proc/sys/fs/nfs`. The
    // table lives in static storage, so the pointer is valid until the
    // module is unloaded. The two data pointers are the addresses of live C
    // globals, and the two bound pointers are the addresses of the Rust
    // statics above, which `proc_dointvec_minmax` only reads (the cast to
    // mutable mirrors the C `(int *)&` cast and is never written).
    unsafe {
        let table = &raw mut NFS4_CB_SYSCTLS as *mut bindings::ctl_table;

        table.add(0).write(callback_tcpport_sysctl(
            c_str!("nfs_callback_tcpport"),
            &raw mut nfs_callback_set_tcpport as *mut c_void,
        ));
        table.add(1).write(idmap_timeout_sysctl(
            c_str!("idmap_cache_timeout"),
            &raw mut nfs_idmap_cache_timeout as *mut c_void,
        ));

        // The C half registers the table unconditionally on every call, so
        // there is no is_null guard here; init_nfs_v4() runs the function
        // exactly once per module load.
        NFS4_CALLBACK_SYSCTL_TABLE = bindings::register_sysctl_sz(
            as_char_ptr_in_const_context(c_str!("fs/nfs")),
            table,
            TABLE_LEN,
        );

        if NFS4_CALLBACK_SYSCTL_TABLE.is_null() {
            return -(bindings::ENOMEM as c_int);
        }

        // The C half prints nothing in either case; the line below is the
        // runtime proof that the Rust path executed, so it is only printed
        // when the registration actually returned a header.
        pr_info!("registered /proc/sys/fs/nfs v4 sysctls (Rust)\n");
        0
    }
}

/// `nfs4_unregister_sysctl()` from the C file.
///
/// Runs from `exit_nfs_v4()` (fs/nfs/nfs4super.c:308); the body mirrors the
/// C one exactly, so the header is dropped and cleared unconditionally, and
/// a call after a failed init hits the same `unregister_sysctl_table(NULL)`
/// no-op the C call performs.
#[no_mangle]
extern "C" fn nfs4_unregister_sysctl() {
    // SAFETY: `NFS4_CALLBACK_SYSCTL_TABLE` is only read and written by this
    // file, and the two functions run on the module init/exit path where no
    // concurrent access exists. The pointer was returned by
    // `register_sysctl_sz()` and has not been unregistered yet.
    unsafe {
        bindings::unregister_sysctl_table(NFS4_CALLBACK_SYSCTL_TABLE);
        NFS4_CALLBACK_SYSCTL_TABLE = core::ptr::null_mut();
    }
}
