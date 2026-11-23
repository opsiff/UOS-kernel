// SPDX-License-Identifier: GPL-2.0

//! `/proc/version`.
//!
//! The `CONFIG_RUST=y` half of the unit in `fs/proc/version.c`. In that
//! configuration the C side builds to an empty object, and the file created
//! below is the only registration of `/proc/version`; with `CONFIG_RUST=n`
//! the C show/init pair is used and this file is not built.

use core::ffi::{c_int, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::str::as_char_ptr_in_const_context;

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"proc_version\0";

/// `version_proc_show()` of `fs/proc/version.c`, same body.
///
/// `linux_proc_banner` is `"%s version %s" " (" LINUX_COMPILE_BY "@"
/// LINUX_COMPILE_HOST ")" " (" LINUX_COMPILER ") %s\n"` (init/version.c), so
/// the three substitutions are exactly the fields the C callback reads through
/// the `utsname()` macro, i.e. `current->nsproxy->uts_ns->name`:
/// `sysname`, `release`, `version`.
///
/// The kernel builds with `-funsigned-char`, so bindgen maps C `char` to
/// `u8` (`c_char = u8` in rust/ffi.rs); the casts below target `u8` to
/// match the typed `fmt` argument of `bindings::seq_printf()` and the
/// `[c_char; 65]` UTS name arrays. Casting to `core::ffi::c_char` (`i8`)
/// would not compile against the real bindings surface.
///
/// # Safety
///
/// `m` must be the live `struct seq_file` the proc layer passes for this
/// read; this callback keeps no pointer to it.
#[no_mangle]
unsafe extern "C" fn version_proc_show(m: *mut bindings::seq_file, _v: *mut c_void) -> c_int {
    // SAFETY: `uts_ns_of_current()` is the `current->nsproxy->uts_ns`
    // dereference wrapped in rust/helpers/utsname.c; the namespace stays alive
    // while its task runs, so it outlives this read. The three fields are
    // NUL-terminated `char` arrays inside it and are only read here, exactly
    // as the C `seq_printf()` does without taking `uts_sem`. `seq_printf`
    // copies the formatted bytes into the seq buffer and keeps no pointer.
    unsafe {
        let uts_ns = bindings::uts_ns_of_current();
        bindings::seq_printf(
            m,
            (&raw const bindings::linux_proc_banner).cast::<u8>(),
            (&raw const (*uts_ns).name.sysname).cast::<u8>(),
            (&raw const (*uts_ns).name.release).cast::<u8>(),
            (&raw const (*uts_ns).name.version).cast::<u8>(),
        );
    }
    0
}

/// `proc_version_init()` of `fs/proc/version.c`, same calls.
///
/// `proc_create_single(name, mode, parent, show)` is the macro form of
/// `proc_create_single_data(name, mode, parent, show, NULL)`
/// (include/linux/proc_fs.h), so the expansion is spelled out with a null
/// `data`. `pde_make_permanent()` marks the entry so the proc layer never
/// frees it, which the C side does through the static inline of the same name
/// (rust/helpers/proc.c).
#[no_mangle]
#[link_section = ".init.text"]
extern "C" fn proc_version_init() -> c_int {
    // SAFETY: `version_proc_show` has the show callback type and the call has
    // no other precondition; the C side passes the same arguments. The helper
    // only sets the permanent flag on the freshly created entry, which is
    // valid as long as the registration succeeded and is the same value the C
    // side passes even when creation failed (the flag write on NULL would be
    // a bug in both halves, but /proc root creation cannot fail here).
    unsafe {
        let pde = bindings::proc_create_single_data(
            as_char_ptr_in_const_context(c_str!("version")),
            0,
            core::ptr::null_mut(),
            Some(version_proc_show),
            core::ptr::null_mut(),
        );
        bindings::pde_make_permanent(pde);
    }

    pr_info!("registered /proc/version (Rust)\n");
    0
}

// The C side uses `fs_initcall()`, which puts its entry in
// `.initcall5.init`. Emit that same section from Rust so the level cannot
// drift. On architectures with PC-relative initcall entries the entry is a
// 32-bit self-relative offset, which is also how `module!` emits its
// built-in initializers.
#[cfg(not(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS))]
#[used(compiler)]
#[link_section = ".initcall5.init"]
static __PROC_VERSION_INITCALL: extern "C" fn() -> c_int = proc_version_init;

#[cfg(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS)]
core::arch::global_asm!(
    r#".section ".initcall5.init", "a"
__initcall_proc_version_init5:
    .long proc_version_init - .
    .previous
"#
);
