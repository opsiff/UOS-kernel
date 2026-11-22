// SPDX-License-Identifier: GPL-2.0

//! `/proc/uptime`.
//!
//! This is the `CONFIG_RUST=y` half of the two-state split of
//! `fs/proc/uptime.c`. In that configuration the C file is built empty, so
//! this file owns the only registration of the `uptime` entry below `/proc`;
//! with `CONFIG_RUST=n` the C file compiles unchanged.

use core::ffi::{c_int, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::seq_file::SeqFile;
use kernel::seq_print;
use kernel::str::as_char_ptr_in_const_context;

/// `NSEC_PER_SEC`: nanoseconds per second (`include/vdso/time64.h`).
const NSEC_PER_SEC: u64 = 1_000_000_000;

/// `NSEC_PER_SEC / 100`: the divisor the C code applies to both `tv_nsec`
/// fields to print centiseconds (`fs/proc/uptime.c:27,29`).
const NSEC_PER_CENTISEC: u64 = NSEC_PER_SEC / 100;

/// `uptime_proc_show()` in `fs/proc/uptime.c:12-31`, registered by
/// `proc_create_single_data()` as the seq show callback of the entry.
#[no_mangle]
unsafe extern "C" fn uptime_proc_show(m: *mut bindings::seq_file, _v: *mut c_void) -> c_int {
    // SAFETY: `uptime` is a valid, writable `timespec64`; the helper stores
    // `ktime_to_timespec64(ktime_get_boottime())` into it and returns
    // (`fs/proc/uptime.c:20`).
    let mut uptime = bindings::timespec64::default();
    unsafe { bindings::uptime_ktime_get_boottime_ts64(&raw mut uptime) };

    // SAFETY: `uptime` holds the same value the C code passes by pointer; the
    // helper adds the current time namespace's boottime offset through
    // `timespec64_add()`, the call of `fs/proc/uptime.c:21`.
    unsafe { bindings::uptime_timens_add_boottime(&raw mut uptime) };

    // SAFETY: `CPUTIME_IDLE` is the enum value the C code passes and
    // `cpu_possible_mask` the mask it passes (`fs/proc/uptime.c:19`); the
    // helper only reads them and sums the per-CPU idle counters.
    let idle_nsec = unsafe {
        bindings::uptime_kcpustat_field_total(
            bindings::cpu_usage_stat_CPUTIME_IDLE,
            &raw const bindings::__cpu_possible_mask as *const bindings::cpumask,
        )
    };

    // `div_u64_rem()` of `fs/proc/uptime.c:23-24`: `NSEC_PER_SEC` is a
    // constant that fits in `u32`, so plain division and remainder are the
    // same operation for every possible `idle_nsec`.
    let idle_sec = idle_nsec / NSEC_PER_SEC;
    let idle_rem = idle_nsec % NSEC_PER_SEC;

    // SAFETY: `m` is the live `seq_file` the seq core passed to this callback
    // (`fs/proc/uptime.c:25-29`).
    let m = unsafe { SeqFile::from_raw(m) };

    seq_print!(
        m,
        "{}.{:02} {}.{:02}\n",
        uptime.tv_sec as u64,
        (uptime.tv_nsec as u64) / NSEC_PER_CENTISEC,
        idle_sec,
        idle_rem / NSEC_PER_CENTISEC,
    );
    0
}

/// `proc_uptime_init()` in `fs/proc/uptime.c:33-40`.
///
/// Lives in `.init.text` like a C `__init` function, since it runs once from
/// the initcall below.
#[no_mangle]
#[unsafe(link_section = ".init.text")]
extern "C" fn proc_uptime_init() -> c_int {
    // SAFETY: the callback above is the one the C file registers; mode 0 and
    // a NULL parent put the entry in `/proc` with the default `0444` mode,
    // and the trailing data pointer is NULL, the exact expansion of
    // `proc_create_single("uptime", 0, NULL, uptime_proc_show)` in
    // `fs/proc/uptime.c:37`.
    let pde = unsafe {
        bindings::proc_create_single_data(
            as_char_ptr_in_const_context(c_str!("uptime")),
            0,
            core::ptr::null_mut(),
            Some(uptime_proc_show),
            core::ptr::null_mut(),
        )
    };

    // SAFETY: `pde` is the live entry `proc_create_single_data()` just
    // returned; the C side calls `pde_make_permanent()` unconditionally, so a
    // NULL check would drift from it (`fs/proc/uptime.c:38`).
    unsafe { bindings::pde_make_permanent(pde) };

    0
}

// The C side uses `fs_initcall()`, which puts its entry in `.initcall5.init`
// (`__define_initcall(fn, 5)`). Emit that same section from Rust so the level
// does not drift; the same shape as `fs/drop_caches.rs`. On architectures with
// PC-relative initcall entries the entry is a 32-bit self-relative offset,
// which is also how `module!` emits its built-in level-6 initializer.
#[cfg(not(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS))]
#[used(compiler)]
#[unsafe(link_section = ".initcall5.init")]
static __INITCALL_PROC_UPTIME_INIT: extern "C" fn() -> c_int = proc_uptime_init;

#[cfg(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS)]
core::arch::global_asm!(
    r#".section ".initcall5.init", "a"
__initcall_proc_uptime_init5:
    .long proc_uptime_init - .
    .previous
"#
);
