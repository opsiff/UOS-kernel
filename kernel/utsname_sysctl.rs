// SPDX-License-Identifier: GPL-2.0

//! `/proc/sys/kernel` UTS name sysctls.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in
//! `kernel/utsname_sysctl.c`. In that configuration the C file is built empty,
//! so the table below is the only registration of `arch`, `ostype`,
//! `osrelease`, `version`, `hostname` and `domainname`, and the function
//! below is the only definition of `uts_proc_notify()`.

use core::ffi::{c_char, c_int, c_void};
use core::mem::MaybeUninit;

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::str::{as_char_ptr_in_const_context, CStr};

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"utsname_sysctl\0";

/// One UTS name without the trailing NUL, i.e. `__NEW_UTS_LEN`.
const NEW_UTS_LEN: usize = bindings::__NEW_UTS_LEN as usize;

/// One UTS name including the trailing NUL. This is `maxlen` of every entry
/// and the size of the buffer `proc_do_uts_string()` copies around.
const UTS_FIELD_LEN: usize = NEW_UTS_LEN + 1;

/// Number of entries, the same as `ARRAY_SIZE(uts_kern_table)` on the C side.
const TABLE_LEN: usize = 6;

/// Template for one `struct ctl_table` entry.
///
/// The C table leaves `.extra1` and `.extra2` zero; this template does the
/// same, and `uts_entry()` fills in the five fields the C table sets.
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

/// `DEFINE_CTL_TABLE_POLL(hostname_poll)` on the C side.
///
/// `init_waitqueue_head()` cannot be written as a Rust constant, so the
/// storage is zero-initialized here and initialized in `utsname_sysctl_init()`
/// before the entries are registered.
static mut HOSTNAME_POLL: MaybeUninit<bindings::ctl_table_poll> = MaybeUninit::uninit();

/// `DEFINE_CTL_TABLE_POLL(domainname_poll)` on the C side.
static mut DOMAINNAME_POLL: MaybeUninit<bindings::ctl_table_poll> = MaybeUninit::uninit();

/// The six entries registered below `/proc/sys/kernel`.
///
/// `static mut` because the entries are written once by
/// `utsname_sysctl_init()`; the registration keeps the pointer for the
/// lifetime of the kernel, so the storage has to live just as long.
static mut UTS_KERN_TABLE: [bindings::ctl_table; TABLE_LEN] = [EMPTY_CTL_TABLE; TABLE_LEN];

/// Builds one entry of the table; field for field the same as the C entry.
unsafe fn uts_entry(
    name: &'static CStr,
    data: *mut c_void,
    mode: bindings::umode_t,
    poll: *mut bindings::ctl_table_poll,
) -> bindings::ctl_table {
    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(name),
        data,
        maxlen: UTS_FIELD_LEN as c_int,
        mode,
        proc_handler: Some(proc_do_uts_string),
        poll,
        ..EMPTY_CTL_TABLE
    }
}

/// `get_uts()` from the C file: the same field of the current UTS namespace.
///
/// `table->data` is the address of a field of `init_uts_ns.name`.
/// Subtracting the address of `init_uts_ns` turns it into an offset that is
/// valid for any `struct uts_namespace`, which is how the C code reaches the
/// UTS name of the namespace of the caller.
unsafe fn get_uts(table: *const bindings::ctl_table) -> *mut c_void {
    // SAFETY: `table` points at one of the entries this file registered, whose
    // `.data` is the address of a field of `init_uts_ns.name`.
    let field = unsafe { (*table).data as usize };
    // SAFETY: taking the address of the static does not read it.
    let base = (&raw const bindings::init_uts_ns) as usize;
    // SAFETY: the helper returns `current->nsproxy->uts_ns`.
    let uts_ns = unsafe { bindings::uts_ns_of_current() } as usize;

    uts_ns.wrapping_add(field.wrapping_sub(base)) as *mut c_void
}

/// `proc_do_uts_string()` from the C file.
///
/// `proc_dostring()` is called on a copy of the entry, with `.data` pointing
/// at a buffer, so that it can run without holding `uts_sem`. In the write
/// case the original value is read first to support partial writes, and the
/// new value is written back under the write lock.
unsafe extern "C" fn proc_do_uts_string(
    table: *const bindings::ctl_table,
    write: c_int,
    buffer: *mut c_void,
    lenp: *mut usize,
    ppos: *mut bindings::loff_t,
) -> c_int {
    let mut tmp_data = [0 as c_char; UTS_FIELD_LEN];

    // SAFETY: `table` points at a `struct ctl_table` owned by this file, and
    // the copy only has its `.data` redirected at `tmp_data` below.
    let mut uts_table = unsafe { core::ptr::read(table) };
    uts_table.data = tmp_data.as_mut_ptr().cast();

    // SAFETY: `uts_sem` protects the UTS name of the current namespace and
    // `tmp_data` is exactly as large as the name it is copied from.
    unsafe {
        bindings::uts_sem_down_read();
        core::ptr::copy_nonoverlapping(
            get_uts(table).cast::<c_char>(),
            tmp_data.as_mut_ptr(),
            UTS_FIELD_LEN,
        );
        bindings::uts_sem_up_read();
    }

    // SAFETY: the arguments are the ones this handler received, and
    // `uts_table` is a valid entry whose `.data` points at `tmp_data`.
    let r = unsafe { bindings::proc_dostring(&uts_table, write, buffer, lenp, ppos) };

    if write != 0 {
        // SAFETY: only `hostname` and `domainname` are writable, and both
        // have `.poll` set; `tmp_data` holds `UTS_FIELD_LEN` initialized bytes.
        unsafe {
            bindings::add_device_randomness(tmp_data.as_ptr().cast(), UTS_FIELD_LEN);
            bindings::uts_sem_down_write();
            core::ptr::copy_nonoverlapping(
                tmp_data.as_ptr(),
                get_uts(table).cast::<c_char>(),
                UTS_FIELD_LEN,
            );
            bindings::uts_sem_up_write();
            bindings::proc_sys_poll_notify((*table).poll);
        }
    }

    r
}

/// `uts_proc_notify()`, called from `kernel/sys.c` after `sethostname()` and
/// `setdomainname()`.
#[no_mangle]
pub extern "C" fn uts_proc_notify(proc: bindings::uts_proc) {
    // SAFETY: `proc` is one of the `enum uts_proc` values from
    // `include/linux/utsname.h`, and the two callers pass the hostname and
    // domainname entries, whose `.poll` is set in `utsname_sysctl_init()`.
    unsafe {
        let table = (&raw const UTS_KERN_TABLE).cast::<bindings::ctl_table>();
        bindings::proc_sys_poll_notify((*table.add(proc as usize)).poll);
    }
}

/// Registers the six entries; the same body as the C `utsname_sysctl_init()`.
///
/// Lives in `.init.text` like a C `__init` function, since it runs once
/// from the initcall below.
#[no_mangle]
#[link_section = ".init.text"]
extern "C" fn utsname_sysctl_init() -> c_int {
    // SAFETY: this is the only writer of `UTS_KERN_TABLE` and of the two polls,
    // and it runs once from the initcall below, before the entries can be
    // reached through `/proc/sys/kernel`. The table lives in static storage,
    // so the pointer is valid after boot as well.
    unsafe {
        let table = (&raw mut UTS_KERN_TABLE).cast::<bindings::ctl_table>();
        let hostname_poll = (&raw mut HOSTNAME_POLL).cast::<bindings::ctl_table_poll>();
        let domainname_poll = (&raw mut DOMAINNAME_POLL).cast::<bindings::ctl_table_poll>();

        bindings::ctl_table_poll_init(hostname_poll);
        bindings::ctl_table_poll_init(domainname_poll);

        table.add(0).write(uts_entry(
            c_str!("arch"),
            (&raw mut bindings::init_uts_ns.name.machine).cast(),
            0o444,
            core::ptr::null_mut(),
        ));
        table.add(1).write(uts_entry(
            c_str!("ostype"),
            (&raw mut bindings::init_uts_ns.name.sysname).cast(),
            0o444,
            core::ptr::null_mut(),
        ));
        table.add(2).write(uts_entry(
            c_str!("osrelease"),
            (&raw mut bindings::init_uts_ns.name.release).cast(),
            0o444,
            core::ptr::null_mut(),
        ));
        table.add(3).write(uts_entry(
            c_str!("version"),
            (&raw mut bindings::init_uts_ns.name.version).cast(),
            0o444,
            core::ptr::null_mut(),
        ));
        table.add(4).write(uts_entry(
            c_str!("hostname"),
            (&raw mut bindings::init_uts_ns.name.nodename).cast(),
            0o644,
            hostname_poll,
        ));
        table.add(5).write(uts_entry(
            c_str!("domainname"),
            (&raw mut bindings::init_uts_ns.name.domainname).cast(),
            0o644,
            domainname_poll,
        ));

        bindings::register_sysctl_sz(
            as_char_ptr_in_const_context(c_str!("kernel")),
            table,
            TABLE_LEN,
        );
    }

    pr_info!("registered UTS sysctls (Rust)\n");
    0
}

// The C side uses `device_initcall()`, which puts its entry in
// `.initcall6.init`. Emit that same section from Rust so the level does not
// drift. On architectures with PC-relative initcall entries the entry is a
// 32-bit self-relative offset, which is also how `module!` emits its built-in
// level-6 initializer.
#[cfg(not(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS))]
#[used(compiler)]
#[link_section = ".initcall6.init"]
static __UTSNAME_SYSCTL_INITCALL: extern "C" fn() -> c_int = utsname_sysctl_init;

#[cfg(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS)]
core::arch::global_asm!(
    r#".section ".initcall6.init", "a"
__utsname_sysctl_initcall:
    .long utsname_sysctl_init - .
    .previous
"#
);
