// SPDX-License-Identifier: GPL-2.0

//! `/proc/sys/kernel` printk sysctls.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in
//! `kernel/printk/sysctl.c`. In that configuration the C file is built
//! empty, so the table below is the only registration of the seven printk
//! entries, and the function below is the only definition of
//! `printk_sysctl_init()`.

use core::ffi::{c_int, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::str::{as_char_ptr_in_const_context, CStr};

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"printk_sysctl\0";

/// Template for one `struct ctl_table` entry.
///
/// The C table leaves `.poll` and the remaining fields zero; this template
/// does the same, and the builders below fill in the fields each C entry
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

/// Number of entries, the same as `ARRAY_SIZE(printk_sysctls)` on the C side.
const TABLE_LEN: usize = 7;

/// The seven entries registered below `/proc/sys/kernel`.
///
/// `static mut` because the entries are written once by
/// `printk_sysctl_init()`; the registration keeps the pointer for the
/// lifetime of the kernel, so the storage has to live just as long.
static mut PRINTK_SYSCTLS: [bindings::ctl_table; TABLE_LEN] = [EMPTY_CTL_TABLE; TABLE_LEN];

/// `static const int ten_thousand` on the C side: the upper bound of
/// `printk_delay`, which `proc_dointvec_minmax()` reads through `extra2`.
static TEN_THOUSAND: c_int = 10000;

// The tunables are C globals owned by kernel/printk/printk.c and
// lib/vsprintf.c: the table must point at the real variables and not at Rust
// copies, or /proc writes would stop reaching the runtime readers.
// console_printk, printk_delay_msec, dmesg_restrict, devkmsg_log_str and
// kptr_restrict are declared in include/linux/printk.h, which is in the
// bindings allowlist, so they come from `bindings` directly.
// printk_ratelimit_state is only defined in kernel/printk/printk.c and
// devkmsg_sysctl_set_loglvl only declared in kernel/printk/internal.h,
// neither of which is in the allowlist, so the block below repeats those two
// declarations. bindgen maps `int` to c_int and the `struct ratelimit_state`
// layout comes from include/linux/ratelimit_types.h through the allowlist
// chain; both built-in objects link into the same vmlinux, which resolves the
// symbols.
unsafe extern "C" {
    static mut printk_ratelimit_state: bindings::ratelimit_state;
    fn devkmsg_sysctl_set_loglvl(
        table: *const bindings::ctl_table,
        write: c_int,
        buffer: *mut c_void,
        lenp: *mut usize,
        ppos: *mut bindings::loff_t,
    ) -> c_int;
}

/// `proc_dointvec_minmax_sysadmin()` from the C file: writes additionally
/// require `CAP_SYS_ADMIN`, everything else is `proc_dointvec_minmax()`.
unsafe extern "C" fn proc_dointvec_minmax_sysadmin(
    table: *const bindings::ctl_table,
    write: c_int,
    buffer: *mut c_void,
    lenp: *mut usize,
    ppos: *mut bindings::loff_t,
) -> c_int {
    // SAFETY: `capable()` is the exported C symbol from
    // include/linux/capability.h; it checks the calling task's credentials.
    // `CAP_SYS_ADMIN` is the same constant the C side passes.
    if write != 0 && !unsafe { bindings::capable(bindings::CAP_SYS_ADMIN as c_int) } {
        return -(bindings::EPERM as c_int);
    }

    // SAFETY: the five arguments are forwarded unchanged to the C handler,
    // exactly like the C wrapper does.
    unsafe { bindings::proc_dointvec_minmax(table, write, buffer, lenp, ppos) }
}

/// Fills one `ctl_table` entry with the fields the C table sets for the
/// plain `proc_dointvec`-family entries.
fn int_sysctl(
    name: &'static CStr,
    data: *mut c_void,
    maxlen: c_int,
    handler: bindings::proc_handler,
) -> bindings::ctl_table {
    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(name),
        data,
        maxlen,
        mode: 0o644,
        proc_handler: handler,
        ..EMPTY_CTL_TABLE
    }
}

/// Fills one `ctl_table` entry with `extra1`/`extra2` bounds, for the
/// min/max entries.
fn minmax_sysctl(
    name: &'static CStr,
    data: *mut c_void,
    handler: bindings::proc_handler,
    extra1: *mut c_void,
    extra2: *mut c_void,
) -> bindings::ctl_table {
    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(name),
        data,
        maxlen: core::mem::size_of::<c_int>() as c_int,
        mode: 0o644,
        proc_handler: handler,
        extra1,
        extra2,
        ..EMPTY_CTL_TABLE
    }
}

/// `printk_sysctl_init()` from the C file.
///
/// Runs once from `printk_late_init()` (kernel/printk/printk.c:4509), a
/// late initcall. The section keeps the C `__init` placement so the function
/// is freed after boot exactly like the C half.
#[no_mangle]
#[link_section = ".init.text"]
extern "C" fn printk_sysctl_init() {
    // SAFETY: this is the only writer of `PRINTK_SYSCTLS`, and
    // `printk_late_init()` runs it once before anything can read
    // `/proc/sys/kernel`. The table lives in static storage, so the pointer
    // stays valid after boot as well. The data pointers are the addresses of
    // live C globals.
    unsafe {
        let table = &raw mut PRINTK_SYSCTLS as *mut bindings::ctl_table;

        // `console_loglevel` is a macro for `console_printk[0]`
        // (include/linux/printk.h); the address of the array is the address
        // of the first element, which is what the C side stores.
        let console_loglevel = &raw mut bindings::console_printk as *mut c_void;

        let rs = &raw mut printk_ratelimit_state;
        let ratelimit_interval = core::ptr::addr_of_mut!((*rs).interval) as *mut c_void;
        let ratelimit_burst = core::ptr::addr_of_mut!((*rs).burst) as *mut c_void;

        // SAFETY: the helpers only return the addresses of the C constants,
        // that is, `&sysctl_vals[0..2]`, which live for the whole kernel
        // lifetime.
        let zero = bindings::sysctl_zero();
        let one = bindings::sysctl_one();
        let two = bindings::sysctl_two();

        table.add(0).write(int_sysctl(
            c_str!("printk"),
            console_loglevel,
            (4 * core::mem::size_of::<c_int>()) as c_int,
            Some(bindings::proc_dointvec),
        ));
        table.add(1).write(int_sysctl(
            c_str!("printk_ratelimit"),
            ratelimit_interval,
            core::mem::size_of::<c_int>() as c_int,
            Some(bindings::proc_dointvec_jiffies),
        ));
        table.add(2).write(int_sysctl(
            c_str!("printk_ratelimit_burst"),
            ratelimit_burst,
            core::mem::size_of::<c_int>() as c_int,
            Some(bindings::proc_dointvec),
        ));
        table.add(3).write(minmax_sysctl(
            c_str!("printk_delay"),
            &raw mut bindings::printk_delay_msec as *mut c_void,
            Some(bindings::proc_dointvec_minmax),
            zero,
            &raw const TEN_THOUSAND as *mut c_void,
        ));
        table.add(4).write(int_sysctl(
            c_str!("printk_devkmsg"),
            &raw mut bindings::devkmsg_log_str as *mut c_void,
            bindings::DEVKMSG_STR_MAX_SIZE as c_int,
            Some(devkmsg_sysctl_set_loglvl),
        ));
        table.add(5).write(minmax_sysctl(
            c_str!("dmesg_restrict"),
            &raw mut bindings::dmesg_restrict as *mut c_void,
            Some(proc_dointvec_minmax_sysadmin),
            zero,
            one,
        ));
        table.add(6).write(minmax_sysctl(
            c_str!("kptr_restrict"),
            &raw mut bindings::kptr_restrict as *mut c_void,
            Some(proc_dointvec_minmax_sysadmin),
            zero,
            two,
        ));

        // SAFETY: `table` is `PRINTK_SYSCTLS` and `TABLE_LEN` matches the
        // number of initialized entries; the path and the table outlive the
        // registration because the header is never unregistered, exactly like
        // the C side. The function itself logs the only failure case
        // (fs/proc/proc_sysctl.c:1464).
        bindings::__register_sysctl_init(
            as_char_ptr_in_const_context(c_str!("kernel")),
            table,
            as_char_ptr_in_const_context(c_str!("printk_sysctls")),
            TABLE_LEN,
        );
    }

    // The C half prints nothing; the line below is the runtime proof that the
    // Rust path executed (M5).
    pr_info!("registered /proc/sys/kernel printk sysctls (Rust)\n");
}
