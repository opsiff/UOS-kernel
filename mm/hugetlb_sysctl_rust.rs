// SPDX-License-Identifier: GPL-2.0

//! `/proc/sys/vm` HugeTLB sysctls.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in
//! `mm/hugetlb_sysctl.c`. In that configuration the C file is built empty, so
//! the table below is the only registration of `nr_hugepages`,
//! `nr_hugepages_mempolicy`, `hugetlb_shm_group`, `nr_overcommit_hugepages`
//! and `movable_gigantic_pages`, and the function below is the only
//! definition of `hugetlb_sysctl_init()`.

use core::ffi::c_int;

#[cfg(CONFIG_SYSCTL)]
use core::ffi::c_void;

#[cfg(CONFIG_SYSCTL)]
use kernel::bindings;
#[cfg(CONFIG_SYSCTL)]
use kernel::c_str;
#[cfg(CONFIG_SYSCTL)]
use kernel::prelude::*;
#[cfg(CONFIG_SYSCTL)]
use kernel::str::{as_char_ptr_in_const_context, CStr};

/// `int movable_gigantic_pages;` in `mm/hugetlb_sysctl.c`.
///
/// With `CONFIG_RUST=y` the C file builds to an empty object, so this file
/// provides the definition that `include/linux/hugetlb.h:171` declares and
/// the `hugepage_movable_supported()` inline (`include/linux/hugetlb.h:969`)
/// reads. The C definition is a plain `int` (mm/hugetlb_sysctl.c:23), so both
/// halves are zero-initialized in `.bss`; the `__read_mostly` on the extern
/// declaration does not affect placement. `#[used]` keeps the symbol in the
/// object for the `CONFIG_SYSCTL=n` configuration, where nothing in this
/// file references it. `#[export_name]` keeps the C symbol
/// `movable_gigantic_pages` so the C readers resolve it unchanged; the Rust
/// item name follows the lint-required upper-case convention.
#[export_name = "movable_gigantic_pages"]
#[used]
static mut MOVABLE_GIGANTIC_PAGES: c_int = 0;

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
///
/// Gated together with the sysctl code below, which is its only user.
#[cfg(CONFIG_SYSCTL)]
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"hugetlb_sysctl\0";

/// Template for one `struct ctl_table` entry.
///
/// The C table leaves `.poll` and the remaining fields zero; this template
/// does the same, and the builders below fill in the fields each C entry
/// sets.
#[cfg(CONFIG_SYSCTL)]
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

/// Number of `nr_hugepages_mempolicy` entries, one under `CONFIG_NUMA`.
#[cfg(all(CONFIG_SYSCTL, CONFIG_NUMA))]
const MEMPOLICY_ENTRIES: usize = 1;
#[cfg(all(CONFIG_SYSCTL, not(CONFIG_NUMA)))]
const MEMPOLICY_ENTRIES: usize = 0;

/// Number of `movable_gigantic_pages` entries, one under
/// `CONFIG_ARCH_ENABLE_HUGEPAGE_MIGRATION`.
#[cfg(all(CONFIG_SYSCTL, CONFIG_ARCH_ENABLE_HUGEPAGE_MIGRATION))]
const MIGRATION_ENTRIES: usize = 1;
#[cfg(all(CONFIG_SYSCTL, not(CONFIG_ARCH_ENABLE_HUGEPAGE_MIGRATION)))]
const MIGRATION_ENTRIES: usize = 0;

/// Number of entries, the same as `ARRAY_SIZE(hugetlb_table)` on the C side.
#[cfg(CONFIG_SYSCTL)]
const TABLE_LEN: usize = 3 + MEMPOLICY_ENTRIES + MIGRATION_ENTRIES;

/// The entries registered below `/proc/sys/vm`.
///
/// `static mut` because the entries are written once by
/// `hugetlb_sysctl_init()`; the registration keeps the pointer for the
/// lifetime of the kernel, so the storage has to live just as long.
#[cfg(CONFIG_SYSCTL)]
static mut HUGETLB_TABLE: [bindings::ctl_table; TABLE_LEN] = [EMPTY_CTL_TABLE; TABLE_LEN];

// `int sysctl_hugetlb_shm_group` is declared in include/linux/hugetlb.h:172
// and defined in fs/hugetlbfs/inode.c:67, which reads it at :1488 through
// `make_kgid()`; the table must point at the real variable and not at a Rust
// copy, or /proc writes would stop reaching that reader. The header is not in
// the bindings allowlist, so the block below repeats the declaration with
// the bindgen mapping (`int` to c_int).
#[cfg(CONFIG_SYSCTL)]
unsafe extern "C" {
    static mut sysctl_hugetlb_shm_group: c_int;
}

// mm/hugetlb_internal.h:105-107 declares `__nr_hugepages_store_common()` and
// mm/hugetlb.c:4152 defines it. The header is not in the bindings allowlist
// and `struct hstate` is not in the bindings either, so the pointer is
// `*mut c_void` here; the helpers take and return the same erased type and
// the ABI is identical, because the C side only ever passes the pointer
// through. bindgen maps `bool` to `bool`, `int` to c_int,
// `unsigned long` to usize (the same 64-bit width as `size_t` on x86_64, the
// mapping the real bindings_helpers_generated.rs uses; the M1 build proves
// `ssize_t` to isize.
// CONFIG_HUGETLBFS is bool (fs/Kconfig:250), so built-in is the only form:
// vmlinux resolves the symbol from the sibling C objects of the same
// hugetlb.o.
#[cfg(CONFIG_SYSCTL)]
unsafe extern "C" {
    fn __nr_hugepages_store_common(
        obey_mempolicy: bool,
        h: *mut c_void,
        nid: c_int,
        count: usize,
        len: usize,
    ) -> isize;
}

/// `proc_hugetlb_doulongvec_minmax()` from the C file.
///
/// Duplicates the entry, retargets `.data` at `out` so the read or write hits
/// the local `tmp` instead of the NULL `.data` the entry carries, and calls
/// `proc_doulongvec_minmax()`.
#[cfg(CONFIG_SYSCTL)]
unsafe extern "C" fn proc_hugetlb_doulongvec_minmax(
    table: *const bindings::ctl_table,
    write: c_int,
    buffer: *mut c_void,
    length: *mut usize,
    ppos: *mut bindings::loff_t,
    out: *mut usize,
) -> c_int {
    // SAFETY: `table` points at the live entry the sysctl core handed to the
    // calling handler; reading it copies the entry, as C does with
    // `dup_table = *table`.
    let mut dup_table = unsafe { core::ptr::read(table) };

    dup_table.data = out.cast::<c_void>();

    // SAFETY: `dup_table` is a stack copy of the entry with `.data` retargeted
    // at `out`, exactly like the C `dup_table`; every other field keeps the
    // value the C side passes to `proc_doulongvec_minmax()`.
    unsafe { bindings::proc_doulongvec_minmax(&raw mut dup_table, write, buffer, length, ppos) }
}

/// `hugetlb_sysctl_handler_common()` from the C file, shared by
/// `nr_hugepages` and `nr_hugepages_mempolicy`.
#[cfg(CONFIG_SYSCTL)]
unsafe extern "C" fn hugetlb_sysctl_handler_common(
    obey_mempolicy: bool,
    table: *const bindings::ctl_table,
    write: c_int,
    buffer: *mut c_void,
    length: *mut usize,
    ppos: *mut bindings::loff_t,
) -> c_int {
    // SAFETY: the helper only returns `&default_hstate`, the same address the
    // C handler takes `h` from.
    let h = unsafe { bindings::default_hstate() };

    // SAFETY: `h` is `&default_hstate`; the helper reads the `max_huge_pages`
    // field, exactly like the C initializer of `tmp`.
    let mut tmp = unsafe { bindings::hstate_max_huge_pages(h) };

    // SAFETY: `hugepages_supported()` is the C macro `(HPAGE_SHIFT != 0)`,
    // which the helper wraps.
    if !unsafe { bindings::hugepages_supported() } {
        return -(bindings::EOPNOTSUPP as c_int);
    }

    let ret =
        unsafe { proc_hugetlb_doulongvec_minmax(table, write, buffer, length, ppos, &raw mut tmp) };

    if ret != 0 {
        return ret;
    }

    if write != 0 {
        // SAFETY: `length` is the `size_t *` the sysctl core hands to every
        // handler; `h` is `&default_hstate`; `tmp` holds the value
        // `proc_doulongvec_minmax()` wrote; `NUMA_NO_NODE` is the same
        // constant the C side passes. `__nr_hugepages_store_common()` is the
        // same C function the C handler calls.
        unsafe {
            __nr_hugepages_store_common(obey_mempolicy, h, bindings::NUMA_NO_NODE, tmp, *length)
                as c_int
        }
    } else {
        ret
    }
}

/// `hugetlb_sysctl_handler()` from the C file: `obey_mempolicy == false`.
#[cfg(CONFIG_SYSCTL)]
unsafe extern "C" fn hugetlb_sysctl_handler(
    table: *const bindings::ctl_table,
    write: c_int,
    buffer: *mut c_void,
    length: *mut usize,
    ppos: *mut bindings::loff_t,
) -> c_int {
    // SAFETY: forwarded unchanged to the common handler.
    unsafe { hugetlb_sysctl_handler_common(false, table, write, buffer, length, ppos) }
}

/// `hugetlb_mempolicy_sysctl_handler()` from the C file:
/// `obey_mempolicy == true`.
#[cfg(all(CONFIG_SYSCTL, CONFIG_NUMA))]
unsafe extern "C" fn hugetlb_mempolicy_sysctl_handler(
    table: *const bindings::ctl_table,
    write: c_int,
    buffer: *mut c_void,
    length: *mut usize,
    ppos: *mut bindings::loff_t,
) -> c_int {
    // SAFETY: forwarded unchanged to the common handler.
    unsafe { hugetlb_sysctl_handler_common(true, table, write, buffer, length, ppos) }
}

/// `hugetlb_overcommit_handler()` from the C file.
#[cfg(CONFIG_SYSCTL)]
unsafe extern "C" fn hugetlb_overcommit_handler(
    table: *const bindings::ctl_table,
    write: c_int,
    buffer: *mut c_void,
    length: *mut usize,
    ppos: *mut bindings::loff_t,
) -> c_int {
    // SAFETY: as in `hugetlb_sysctl_handler_common()`.
    let h = unsafe { bindings::default_hstate() };

    // SAFETY: `h` is `&default_hstate`; the helper reads the
    // `nr_overcommit_huge_pages` field, exactly like the C initializer of
    // `tmp`.
    let mut tmp = unsafe { bindings::hstate_nr_overcommit_huge_pages(h) };

    // SAFETY: `hugepages_supported()` is the C macro `(HPAGE_SHIFT != 0)`,
    // which the helper wraps.
    if !unsafe { bindings::hugepages_supported() } {
        return -(bindings::EOPNOTSUPP as c_int);
    }

    // SAFETY: `hstate_is_gigantic_no_runtime()` is the inline in
    // mm/hugetlb_internal.h, which the helper wraps unchanged.
    if write != 0 && unsafe { bindings::hstate_is_gigantic_no_runtime(h) } {
        return -(bindings::EINVAL as c_int);
    }

    let ret =
        unsafe { proc_hugetlb_doulongvec_minmax(table, write, buffer, length, ppos, &raw mut tmp) };

    if ret != 0 {
        return ret;
    }

    if write != 0 {
        // SAFETY: the helper takes `&hugetlb_lock` and performs the same
        // lock + store + unlock sequence the C handler does.
        unsafe { bindings::hstate_set_nr_overcommit_huge_pages(h, tmp) };
    }

    ret
}

/// Fills one entry for the four `proc_doulongvec_minmax()` entries: `.data`
/// is NULL because the handler writes through the duplicated entry.
#[cfg(CONFIG_SYSCTL)]
fn doulongvec_sysctl(name: &'static CStr, handler: bindings::proc_handler) -> bindings::ctl_table {
    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(name),
        data: core::ptr::null_mut(),
        maxlen: core::mem::size_of::<usize>() as c_int,
        mode: 0o644,
        proc_handler: handler,
        ..EMPTY_CTL_TABLE
    }
}

/// Fills one entry for the two `proc_dointvec` entries.
#[cfg(CONFIG_SYSCTL)]
fn dointvec_sysctl(name: &'static CStr, data: *mut c_void, maxlen: c_int) -> bindings::ctl_table {
    bindings::ctl_table {
        procname: as_char_ptr_in_const_context(name),
        data,
        maxlen,
        mode: 0o644,
        proc_handler: Some(bindings::proc_dointvec),
        ..EMPTY_CTL_TABLE
    }
}

/// Index of `hugetlb_shm_group`, after the optional mempolicy entry.
#[cfg(all(CONFIG_SYSCTL, CONFIG_NUMA))]
const SHM_GROUP_IDX: usize = 2;
#[cfg(all(CONFIG_SYSCTL, not(CONFIG_NUMA)))]
const SHM_GROUP_IDX: usize = 1;

/// Index of `nr_overcommit_hugepages`.
#[cfg(all(CONFIG_SYSCTL, CONFIG_NUMA))]
const OVERCOMMIT_IDX: usize = 3;
#[cfg(all(CONFIG_SYSCTL, not(CONFIG_NUMA)))]
const OVERCOMMIT_IDX: usize = 2;

/// Index of `movable_gigantic_pages`, the last entry.
#[cfg(all(CONFIG_SYSCTL, CONFIG_NUMA, CONFIG_ARCH_ENABLE_HUGEPAGE_MIGRATION))]
const MOVABLE_IDX: usize = 4;
#[cfg(all(CONFIG_SYSCTL, not(CONFIG_NUMA), CONFIG_ARCH_ENABLE_HUGEPAGE_MIGRATION))]
const MOVABLE_IDX: usize = 3;

/// Writes the `nr_hugepages_mempolicy` entry at index 1.
#[cfg(all(CONFIG_SYSCTL, CONFIG_NUMA))]
fn write_mempolicy_entry(table: *mut bindings::ctl_table) {
    // SAFETY: `table` is `HUGETLB_TABLE` and index 1 is the mempolicy entry
    // in the CONFIG_NUMA layout.
    unsafe {
        table.add(1).write(doulongvec_sysctl(
            c_str!("nr_hugepages_mempolicy"),
            Some(hugetlb_mempolicy_sysctl_handler),
        ));
    }
}

/// Placeholder for the CONFIG_NUMA=n layout, which has no mempolicy entry.
#[cfg(all(CONFIG_SYSCTL, not(CONFIG_NUMA)))]
fn write_mempolicy_entry(_table: *mut bindings::ctl_table) {}

/// Writes the `movable_gigantic_pages` entry, the last one.
#[cfg(all(CONFIG_SYSCTL, CONFIG_ARCH_ENABLE_HUGEPAGE_MIGRATION))]
fn write_movable_entry(table: *mut bindings::ctl_table) {
    // SAFETY: `table` is `HUGETLB_TABLE`; `MOVABLE_IDX` is the index of the
    // last entry in this configuration and `movable_gigantic_pages` is the
    // live variable defined in this file.
    unsafe {
        table.add(MOVABLE_IDX).write(dointvec_sysctl(
            c_str!("movable_gigantic_pages"),
            (&raw mut MOVABLE_GIGANTIC_PAGES).cast::<c_void>(),
            core::mem::size_of::<c_int>() as c_int,
        ));
    }
}

/// Compile-time binding of the entry indices to the table length.
#[cfg(CONFIG_SYSCTL)]
const _: () = assert!(SHM_GROUP_IDX < TABLE_LEN);
#[cfg(CONFIG_SYSCTL)]
const _: () = assert!(OVERCOMMIT_IDX < TABLE_LEN);
#[cfg(all(CONFIG_SYSCTL, CONFIG_ARCH_ENABLE_HUGEPAGE_MIGRATION))]
const _: () = assert!(MOVABLE_IDX == TABLE_LEN - 1);

/// Placeholder for the CONFIG_ARCH_ENABLE_HUGEPAGE_MIGRATION=n layout.
#[cfg(all(CONFIG_SYSCTL, not(CONFIG_ARCH_ENABLE_HUGEPAGE_MIGRATION)))]
fn write_movable_entry(_table: *mut bindings::ctl_table) {}

/// `hugetlb_sysctl_init()` from the C file.
///
/// Runs once from `hugetlb_init()` (mm/hugetlb.c:4239), a `subsys_initcall`.
/// The section keeps the C `__init` placement so the function is freed after
/// boot exactly like the C half.
#[cfg(CONFIG_SYSCTL)]
#[no_mangle]
#[link_section = ".init.text"]
extern "C" fn hugetlb_sysctl_init() {
    // SAFETY: this is the only writer of `HUGETLB_TABLE`, and
    // `hugetlb_init()` runs it once before anything can read `/proc/sys/vm`.
    // The table lives in static storage, so the pointer stays valid after
    // boot as well. The data pointers are the addresses of live C globals,
    // or NULL exactly where the C table sets NULL.
    unsafe {
        let table = &raw mut HUGETLB_TABLE as *mut bindings::ctl_table;

        table.add(0).write(doulongvec_sysctl(
            c_str!("nr_hugepages"),
            Some(hugetlb_sysctl_handler),
        ));
        write_mempolicy_entry(table);
        table.add(SHM_GROUP_IDX).write(dointvec_sysctl(
            c_str!("hugetlb_shm_group"),
            (&raw mut sysctl_hugetlb_shm_group).cast::<c_void>(),
            core::mem::size_of::<bindings::gid_t>() as c_int,
        ));
        table.add(OVERCOMMIT_IDX).write(doulongvec_sysctl(
            c_str!("nr_overcommit_hugepages"),
            Some(hugetlb_overcommit_handler),
        ));
        write_movable_entry(table);

        // SAFETY: `table` is `HUGETLB_TABLE` and `TABLE_LEN` matches the
        // number of initialized entries; the path and the table outlive the
        // registration because the header is never unregistered, exactly
        // like the C side. The function itself logs the only failure case.
        bindings::__register_sysctl_init(
            as_char_ptr_in_const_context(c_str!("vm")),
            table,
            as_char_ptr_in_const_context(c_str!("hugetlb_table")),
            TABLE_LEN,
        );

        // The C half prints nothing; the line below is the runtime proof
        // that the Rust path executed (M5).
        pr_info!("registered /proc/sys/vm hugetlb sysctls (Rust)\n");
    }
}
