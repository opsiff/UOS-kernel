// SPDX-License-Identifier: GPL-2.0-or-later

//! `/proc/sys/fs/ntfs/ntfs-debug` sysctl.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in
//! `fs/ntfs/sysctl.c`. In that configuration the C file is built empty, so
//! the table below is the only registration of the `ntfs-debug` entry and
//! the function below is the only definition of `ntfs_sysctl()`.
//!
//! The C implementation is compiled unchanged when `CONFIG_RUST=n`, and both
//! halves are compiled empty when `CONFIG_NTFS_DEBUG` or `CONFIG_SYSCTL`
//! is off, the same conditions under which `fs/ntfs/sysctl.c` has no body.

#![cfg(all(CONFIG_NTFS_DEBUG, CONFIG_SYSCTL))]

use core::ffi::{c_int, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::str::as_char_ptr_in_const_context;

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"ntfs_sysctl\0";

// `int debug_msgs` from `fs/ntfs/debug.c`. It lives in a private fs header
// that never reaches bindgen, and both the C file and this one are linked
// into the same `ntfs` module, so the symbol resolves here directly.
unsafe extern "C" {
    #[link_name = "debug_msgs"]
    static mut DEBUG_MSGS: c_int;
}

/// Template for one `struct ctl_table` entry.
///
/// The C table leaves the unused fields zero; this template does the same, and
/// `debug_entry()` fills in the five fields the C table sets.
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

/// Number of entries, the same as `ARRAY_SIZE(ntfs_sysctls)` on the C side.
const TABLE_LEN: usize = 1;

/// The entry registered below `/proc/sys/fs/ntfs`.
///
/// `static mut` because the entry is written once by `ntfs_sysctl(1)`; the
/// registration keeps the pointer for the lifetime of the module, so the
/// storage has to live just as long.
static mut NTFS_SYSCTLS: [bindings::ctl_table; TABLE_LEN] = [EMPTY_CTL_TABLE; TABLE_LEN];

/// The registered table header, the same role as `sysctls_root_table` in C.
static mut SYSCTLS_ROOT_TABLE: *mut bindings::ctl_table_header = core::ptr::null_mut();

/// Builds the entry; field for field the same as the C entry.
fn debug_entry() -> bindings::ctl_table {
    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(c_str!("ntfs-debug")),
        data: (&raw mut DEBUG_MSGS).cast::<c_void>(),
        maxlen: core::mem::size_of::<c_int>() as c_int,
        mode: 0o644,
        proc_handler: Some(bindings::proc_dointvec),
        ..EMPTY_CTL_TABLE
    }
}

/// `ntfs_sysctl()` from the C file: add (1) or remove (0) the sysctl.
///
/// Called by `fs/ntfs/super.c` from `init_ntfs_fs()` and
/// `exit_ntfs_fs()`. Returns 0 on success or `-ENOMEM` on error, like the
/// C implementation.
#[unsafe(no_mangle)]
extern "C" fn ntfs_sysctl(add: c_int) -> c_int {
    // SAFETY: this function is the only writer of `NTFS_SYSCTLS` and
    // `SYSCTLS_ROOT_TABLE`, and the two call sites in `fs/ntfs/super.c`
    // run in module lifecycle order (init before exit), so the entry is
    // written before it is registered and the header is unregistered before
    // it is nulled.
    unsafe {
        if add != 0 {
            // SAFETY: `NTFS_SYSCTLS` is a valid static array of one entry,
            // and `DEBUG_MSGS` lives for the whole module lifetime, so the
            // `.data` pointer stays valid while the entry is registered.
            (&raw mut NTFS_SYSCTLS)
                .cast::<bindings::ctl_table>()
                .write(debug_entry());

            // SAFETY: the table pointer is the one above, the two strings are
            // NUL-terminated string literals, and `TABLE_LEN` matches the
            // one live entry.
            SYSCTLS_ROOT_TABLE = bindings::register_sysctl_sz(
                as_char_ptr_in_const_context(c_str!("fs/ntfs")),
                (&raw mut NTFS_SYSCTLS)
                    .cast::<bindings::ctl_table>()
                    .cast_const(),
                TABLE_LEN,
            );
            if SYSCTLS_ROOT_TABLE.is_null() {
                return ENOMEM.to_errno();
            }

            pr_info!("registered the ntfs-debug sysctl (Rust)\n");
        } else {
            // SAFETY: the pointer is NULL or the header registered above;
            // passing NULL on the remove path mirrors the C code.
            bindings::unregister_sysctl_table(SYSCTLS_ROOT_TABLE);
            SYSCTLS_ROOT_TABLE = core::ptr::null_mut();
        }
    }

    0
}
