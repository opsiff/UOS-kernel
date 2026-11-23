// SPDX-License-Identifier: GPL-2.0

//! `/proc/loadavg`.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in
//! `fs/proc/loadavg.c`. In that configuration the C file is built empty, so
//! the entry below is the only registration of `/proc/loadavg`, and the show
//! function below is the only producer of the file contents.

use core::ffi::{c_int, c_uint, c_ulong, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::seq_file::SeqFile;
use kernel::seq_print;
use kernel::str::as_char_ptr_in_const_context;

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"proc_loadavg\0";

/// `FSHIFT` from `include/linux/sched/loadavg.h`: the fixed-point precision.
const FSHIFT: c_uint = 11;

/// `FIXED_1` from the same header: `1.0` in fixed point.
const FIXED_1: c_ulong = 1 << FSHIFT;

/// `LOAD_INT(x)` from the same header: the integer part.
fn load_int(x: c_ulong) -> c_ulong {
    x >> FSHIFT
}

/// `LOAD_FRAC(x)` from the same header: the fraction as two digits.
fn load_frac(x: c_ulong) -> c_ulong {
    load_int((x & (FIXED_1 - 1)) * 100)
}

// `get_avenrun()` is declared in include/linux/sched/loadavg.h and defined in
// kernel/sched/loadavg.c; `nr_running()` and `nr_threads` are declared in
// include/linux/sched/stat.h and defined in kernel/sched/core.c and
// kernel/fork.c. None of the headers is in the bindings allowlist, so the
// block below repeats the declarations with the bindgen mapping. fs/proc is
// always built in, so the built-in link resolves the symbols.
unsafe extern "C" {
    fn get_avenrun(loads: *mut c_ulong, offset: c_ulong, shift: c_int);

    fn nr_running() -> c_uint;

    static mut nr_threads: c_int;
}

/// `loadavg_proc_show()` from the C file.
unsafe extern "C" fn loadavg_proc_show(m: *mut bindings::seq_file, _v: *mut c_void) -> c_int {
    // SAFETY: `single_open` hands `show` a valid `seq_file` for the duration
    // of the call, and no other thread touches it meanwhile.
    let seq = unsafe { SeqFile::from_raw(m) };

    let mut avnrun = [0 as c_ulong; 3];

    // SAFETY: `get_avenrun()` writes exactly the three elements of `avnrun`,
    // the same call the C file makes with `FIXED_1/200` and shift 0.
    unsafe { get_avenrun(avnrun.as_mut_ptr(), FIXED_1 / 200, 0) };

    // SAFETY: these are the same plain reads the C file makes. The helper
    // below runs the exact C expression for the last pid; the values are
    // racy by design, exactly like the C side.
    let (running, threads, last_pid) = unsafe {
        (
            nr_running(),
            nr_threads,
            (bindings::loadavg_idr_cursor() as c_int).wrapping_sub(1),
        )
    };

    seq_print!(
        seq,
        "{}.{:02} {}.{:02} {}.{:02} {}/{} {}\n",
        load_int(avnrun[0]),
        load_frac(avnrun[0]),
        load_int(avnrun[1]),
        load_frac(avnrun[1]),
        load_int(avnrun[2]),
        load_frac(avnrun[2]),
        running,
        threads,
        last_pid,
    );

    0
}

/// `proc_loadavg_init()` from the C file.
///
/// Runs once from the `fs_initcall` below; the section keeps the C `__init`
/// placement so the function is freed after boot exactly like the C half.
#[no_mangle]
// `unsafe(...)` attribute form so the file also typechecks under edition 2024
// in the rustc smoke; the real rustc_o_rs build is edition 2021.
#[unsafe(link_section = ".init.text")]
extern "C" fn proc_loadavg_init() -> c_int {
    // SAFETY: the name pointer and the show function pointer have exactly the
    // types `proc_create_single_data()` expects and outlive the call. The C
    // side does not check the returned pointer before `pde_make_permanent()`,
    // so this side does not either.
    let pde = unsafe {
        bindings::proc_create_single_data(
            as_char_ptr_in_const_context(c_str!("loadavg")),
            0,
            core::ptr::null_mut(),
            Some(loadavg_proc_show),
            core::ptr::null_mut(),
        )
    };

    // SAFETY: `pde` is the fresh entry `proc_create_single_data()` returned;
    // the helper only sets `PROC_ENTRY_PERMANENT`, the same call the C file
    // makes, so the inode caching behavior is identical.
    unsafe { bindings::pde_make_permanent(pde) };

    // The C half prints nothing; the line below is the runtime proof that the
    // Rust path executed (M5).
    pr_info!("registered /proc/loadavg (Rust)\n");

    0
}

// The C side uses `fs_initcall()`, which puts its entry in `.initcall5.init`
// (`__define_initcall(fn, 5)`). Emit that same section from Rust so the level
// does not drift, the same way fs/drop_caches.rs does.
#[cfg(not(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS))]
#[used(compiler)]
#[unsafe(link_section = ".initcall5.init")]
static __INITCALL_PROC_LOADAVG_INIT: extern "C" fn() -> c_int = proc_loadavg_init;

#[cfg(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS)]
core::arch::global_asm!(
    r#".section ".initcall5.init", "a"
__initcall_proc_loadavg_init5:
    .long proc_loadavg_init - .
    .previous
"#
);
