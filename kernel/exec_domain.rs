// SPDX-License-Identifier: GPL-2.0

//! `/proc/execdomains`.
//!
//! The `CONFIG_RUST=y` half of the unit in `kernel/exec_domain.c`. In that
//! configuration the C side compiles only the `personality` syscall, and the
//! file created below is the only registration of `/proc/execdomains`; with
//! `CONFIG_RUST=n` the C show/init pair is used and this file is not built.

use core::ffi::{c_int, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::str::as_char_ptr_in_const_context;

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"exec_domain\0";

/// The line the file prints: byte for byte the C literal, trailing newline
/// included, so `cat` output does not change with the split.
const DOMAINS_LINE: &[u8] = b"0-0\tLinux           \t[kernel]\n";

/// `execdomains_proc_show()` of `kernel/exec_domain.c`, same body.
///
/// # Safety
///
/// `m` must be the live `struct seq_file` the proc layer passes for this read;
/// this callback keeps no pointer to it.
#[no_mangle]
unsafe extern "C" fn execdomains_proc_show(m: *mut bindings::seq_file, _v: *mut c_void) -> c_int {
    // SAFETY: the proc layer passes a live `struct seq_file`; `seq_write()`
    // copies the bytes into its buffer and keeps no pointer. The C
    // `seq_puts()` on a string constant compiles to exactly this call
    // (include/linux/seq_file.h:122-127: the constant branch is `seq_write()`).
    unsafe {
        bindings::seq_write(
            m,
            DOMAINS_LINE.as_ptr().cast::<c_void>(),
            DOMAINS_LINE.len(),
        );
    }
    0
}

/// `proc_execdomains_init()` of `kernel/exec_domain.c`, same call.
///
/// `proc_create_single(name, mode, parent, show)` is the macro form of
/// `proc_create_single_data(name, mode, parent, show, NULL)`
/// (include/linux/proc_fs.h:108-109), so the expansion is spelled out with a
/// null `data`. The return value is ignored exactly as in C.
#[no_mangle]
#[link_section = ".init.text"]
extern "C" fn proc_execdomains_init() -> c_int {
    // SAFETY: `execdomains_proc_show` has the show callback type and the call
    // has no other precondition; the C side passes the same arguments.
    unsafe {
        bindings::proc_create_single_data(
            as_char_ptr_in_const_context(c_str!("execdomains")),
            0,
            core::ptr::null_mut(),
            Some(execdomains_proc_show),
            core::ptr::null_mut(),
        );
    }

    pr_info!("registered /proc/execdomains (Rust)\n");
    0
}

// `module_init()` places the C entry in `.initcall6.init`; emit that same
// section from Rust so the init level cannot drift. `module!` emits its
// built-in initializer in these two forms as well.
#[cfg(not(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS))]
#[used(compiler)]
#[link_section = ".initcall6.init"]
static __EXECDOMAINS_INITCALL: extern "C" fn() -> c_int = proc_execdomains_init;

#[cfg(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS)]
core::arch::global_asm!(
    r#".section ".initcall6.init", "a"
__initcall_proc_execdomains_init6:
    .long proc_execdomains_init - .
    .previous
"#
);
