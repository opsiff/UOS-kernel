// SPDX-License-Identifier: GPL-2.0

//! `/proc/sys/fs` sysctls shared between filesystems.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in `fs/sysctls.c`.
//! In that configuration the C file is built empty, so the table below is the
//! only registration of `overflowuid` and `overflowgid`.

use core::ffi::{c_int, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::str::{as_char_ptr_in_const_context, CStr};

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"fs_sysctls\0";

/// Template for one `struct ctl_table` entry.
///
/// The C table leaves `.poll` and the other fields zero; this template does the
/// same, and `int_sysctl()` fills in the seven fields the C table sets.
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

/// Number of entries, the same as `ARRAY_SIZE(fs_shared_sysctls)` on the C side.
const TABLE_LEN: usize = 2;

/// The two entries registered below `/proc/sys/fs`.
///
/// `static mut` because the entries are written once by `fs_sysctls_init()`;
/// the registration keeps the pointer for the lifetime of the kernel, so the
/// storage has to live just as long.
static mut FS_SHARED_SYSCTLS: [bindings::ctl_table; TABLE_LEN] = [EMPTY_CTL_TABLE; TABLE_LEN];

/// Builds one entry of the table; field for field the same as the C entry.
fn int_sysctl(name: &'static CStr, data: *mut c_void) -> bindings::ctl_table {
    // SAFETY: the helpers only return the addresses of C constants, that is,
    // `&sysctl_vals[0]` and `&sysctl_vals[10]`.
    let (extra1, extra2) = unsafe { (bindings::sysctl_zero(), bindings::sysctl_maxolduid()) };

    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(name),
        data,
        maxlen: core::mem::size_of::<c_int>() as c_int,
        mode: 0o644,
        proc_handler: Some(bindings::proc_dointvec_minmax),
        extra1,
        extra2,
        ..EMPTY_CTL_TABLE
    }
}

/// Registers the two entries; the same body as the C `init_fs_sysctls()`.
///
/// Lives in `.init.text` like a C `__init` function, since it runs once from
/// the initcall below.
#[no_mangle]
#[link_section = ".init.text"]
extern "C" fn fs_sysctls_init() -> c_int {
    // SAFETY: this is the only writer of `FS_SHARED_SYSCTLS`, and the initcall
    // below runs it once, before anything can read `/proc/sys/fs`. The table
    // lives in static storage, so the pointer is valid after boot as well.
    unsafe {
        let table = &raw mut FS_SHARED_SYSCTLS as *mut bindings::ctl_table;

        table.add(0).write(int_sysctl(
            c_str!("overflowuid"),
            &raw mut bindings::fs_overflowuid as *mut c_void,
        ));
        table.add(1).write(int_sysctl(
            c_str!("overflowgid"),
            &raw mut bindings::fs_overflowgid as *mut c_void,
        ));

        bindings::__register_sysctl_init(
            as_char_ptr_in_const_context(c_str!("fs")),
            table,
            as_char_ptr_in_const_context(c_str!("fs_shared_sysctls")),
            TABLE_LEN,
        );
    }

    pr_info!("registered overflowuid and overflowgid (Rust)\n");
    0
}

// The C side uses `early_initcall()`, which puts its entry in
// `.initcallearly.init`, the group `do_pre_smp_initcalls()` runs before level 0.
// Emit that same section from Rust so the level does not drift. On
// architectures with PC-relative initcall entries the entry is a 32-bit
// self-relative offset, which is also how `module!` emits its built-in
// level-6 initializer.
#[cfg(not(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS))]
#[used(compiler)]
#[link_section = ".initcallearly.init"]
static __FS_SYSCTLS_INITCALL: extern "C" fn() -> c_int = fs_sysctls_init;

#[cfg(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS)]
core::arch::global_asm!(
    r#".section ".initcallearly.init", "a"
__fs_sysctls_initcall:
    .long fs_sysctls_init - .
    .previous
"#
);
