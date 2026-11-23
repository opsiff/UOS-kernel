// SPDX-License-Identifier: GPL-2.0

//! `/proc/consoles` handler.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in
//! `fs/proc/consoles.c`. In that configuration the C file keeps only the
//! `fs_initcall()` that runs `proc_consoles_init()` below, so the
//! `seq_operations` table here is the only implementation of the four
//! callbacks, and the function below is the only registration of
//! `/proc/consoles`.

use core::ffi::{c_int, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::prelude::*;
use kernel::seq_file::{seq_print, SeqFile};
use kernel::str::as_char_ptr_in_const_context;

/// Log prefix for `pr_info!()`, which expects the crate root to provide one.
#[doc(hidden)]
const __LOG_PREFIX: &[u8] = b"consoles\0";

/// Flag and letter pairs, the same as the `con_flags[]` table on the C side.
const CON_FLAGS: [(bindings::cons_flags, u8); 7] = [
    (bindings::cons_flags_CON_ENABLED, b'E'),
    (bindings::cons_flags_CON_CONSDEV, b'C'),
    (bindings::cons_flags_CON_BOOT, b'B'),
    (bindings::cons_flags_CON_NBCON, b'N'),
    (bindings::cons_flags_CON_PRINTBUFFER, b'p'),
    (bindings::cons_flags_CON_BRL, b'b'),
    (bindings::cons_flags_CON_ANYTIME, b'a'),
];

/// Width passed to `seq_setwidth()`, the same `21 - 1` as the C side.
const NAME_COLUMN_WIDTH: usize = 20;

/// `MINORBITS` from `include/linux/kdev_t.h`.
const MINORBITS: u32 = 20;

/// `struct seq_operations consoles_op` from the C file.
static CONSOLES_OP: bindings::seq_operations = bindings::seq_operations {
    start: Some(consoles_start),
    stop: Some(consoles_stop),
    next: Some(consoles_next),
    show: Some(consoles_show),
};

/// `c_start()` from the C file.
///
/// Locks the console list, then walks it until `off == *pos` exactly like
/// `for_each_console()`, returning NULL when the position is past the tail.
unsafe extern "C" fn consoles_start(
    _m: *mut bindings::seq_file,
    pos: *mut bindings::loff_t,
) -> *mut c_void {
    // SAFETY: `console_list_lock()` matches the C side's call; it is released
    // by `consoles_stop()`, which seq_file calls exactly once per open.
    unsafe { bindings::console_list_lock() };

    // SAFETY: `pos` is the seq_file core's own `loff_t` slot, live for the
    // whole traversal.
    let target = unsafe { *pos };

    let mut off: bindings::loff_t = 0;

    // SAFETY: `console_list.first` is only read, and the list head lives for
    // the whole kernel lifetime. The list is immutable while
    // `console_list_lock()` is held, the `for_each_console()` contract.
    let mut node = unsafe { bindings::console_list.first };
    while !node.is_null() {
        // SAFETY: `node` is the `node` member of a registered `struct
        // console` (it came from the list head or from a previous `node.next`
        // of a registered console), so `container_of!` yields a pointer to
        // that console.
        let con = unsafe { kernel::container_of!(node, bindings::console, node) };
        if off == target {
            return con.cast();
        }
        off += 1;

        // SAFETY: `node.next` is only read while the list is locked.
        node = unsafe { (*node).next };
    }

    core::ptr::null_mut()
}

/// `c_next()` from the C file.
unsafe extern "C" fn consoles_next(
    _m: *mut bindings::seq_file,
    v: *mut c_void,
    pos: *mut bindings::loff_t,
) -> *mut c_void {
    // SAFETY: `v` is the `struct console *` handed out by `consoles_start()`
    // or a previous `consoles_next()`, so it is non-NULL and its `node` member
    // is on the list; the list is immutable while the list lock is held.
    unsafe {
        let con = v.cast::<bindings::console>();

        // SAFETY: `pos` is the seq_file core's live `loff_t` slot.
        *pos += 1;

        let next = (*con).node.next;
        if next.is_null() {
            core::ptr::null_mut()
        } else {
            // SAFETY: same `container_of!` reasoning as in
            // `consoles_start()`; `next` is the `node` member of the next
            // registered console.
            kernel::container_of!(next, bindings::console, node).cast()
        }
    }
}

/// `c_stop()` from the C file.
unsafe extern "C" fn consoles_stop(_m: *mut bindings::seq_file, _v: *mut c_void) {
    // SAFETY: releases the lock taken by `consoles_start()`, exactly once per
    // traversal, mirroring the C side.
    unsafe { bindings::console_list_unlock() };
}

/// `show_console_dev()` from the C file.
unsafe extern "C" fn consoles_show(m: *mut bindings::seq_file, v: *mut c_void) -> c_int {
    // SAFETY: the seq_file core passes the `struct console *` returned by
    // `consoles_start()`/`consoles_next()` as `v`, and `m` is the live
    // `seq_file` the core is filling. The raw pointer is kept for the
    // `device()` callback, which takes `*mut console`.
    let con_ptr = v.cast::<bindings::console>();
    let con = unsafe { &*con_ptr };
    let seq = unsafe { SeqFile::from_raw(m) };

    // `dev_t dev = 0` on the C side.
    let mut dev: u32 = 0;

    // The C side calls `con->device()` under `console_lock()` to serialize
    // against other console operations (see fs/proc/consoles.c).
    if let Some(device) = con.device {
        // SAFETY: `console_lock()`/`console_unlock()` match the C side, and
        // `device` is the callback the console driver installed; it is called
        // with the same two arguments the C side passes.
        unsafe {
            bindings::console_lock();
            let mut index: c_int = 0;
            let driver = device(con_ptr, &raw mut index);
            bindings::console_unlock();

            if !driver.is_null() {
                // SAFETY: the driver returned by `device()` is non-NULL and
                // its two int fields are only read.
                let major = (*driver).major as u32;
                let minor_start = (*driver).minor_start as u32;
                // `MKDEV(major, minor_start)` then `dev += index` from the C
                // side; the unsigned wrap matches the C arithmetic.
                dev = ((major << MINORBITS) | minor_start).wrapping_add(index as u32);
            }
        }
    }

    let read_c = if con.read.is_some() { b'R' } else { b'-' };
    let write_c = if con.write.is_some() || (con.flags as u32) & bindings::cons_flags_CON_NBCON != 0
    {
        b'W'
    } else {
        b'-'
    };
    let unblank_c = if con.unblank.is_some() { b'U' } else { b'-' };

    // SAFETY: `name` is the 16-byte array of the live console and is only
    // read here.
    let name_bytes: &[u8] =
        unsafe { core::slice::from_raw_parts(con.name.as_ptr().cast::<u8>(), 16) };

    // The C side builds `flags[]` from `con_flags[]` and prints it with `%s`.
    let mut flags = [0u8; 8];
    for (i, (flag, letter)) in CON_FLAGS.iter().enumerate() {
        flags[i] = if (con.flags as u32) & flag != 0 {
            *letter
        } else {
            b' '
        };
    }
    // flags[7] stays 0, the C side's `flags[a] = 0` after the loop, so the
    // slice ends in exactly one NUL.
    //
    // SAFETY: `flags` was zero-initialized and only indices 0..7 are
    // written by the loop, so byte 7 is the single trailing NUL.
    let flags = unsafe { core::ffi::CStr::from_bytes_with_nul_unchecked(&flags) };

    // SAFETY: the store below is exactly what the C `seq_setwidth(m, 21 - 1)`
    // static inline does, and `m` points to the live `seq_file`.
    unsafe { (*m).pad_until = (*m).count + NAME_COLUMN_WIDTH };

    // C: `seq_printf(m, "%s%d", con->name, con->index)`.
    //
    // Every in-tree console NUL-terminates its name within the 16 bytes, so
    // the common path formats the same bytes. If the array holds no NUL, the
    // C `%s` would keep reading past it; this port prints exactly the 16
    // bytes instead of the C side's overrun (deliberate difference, no
    // in-tree caller reaches it).
    let name = core::ffi::CStr::from_bytes_until_nul(name_bytes);
    match name {
        Ok(name) => seq_print!(seq, "{}{}", name, con.index),
        Err(_) => {
            // SAFETY: `seq_putc` appends one byte to the live `seq_file`.
            for &byte in name_bytes {
                unsafe { bindings::seq_putc(m, byte as c_char) };
            }
            seq_print!(seq, "{}", con.index);
        }
    }

    // C: `seq_pad(m, ' ')`.
    //
    // SAFETY: `seq_pad` appends spaces up to `pad_until` on the live
    // `seq_file`.
    unsafe { bindings::seq_pad(m, b' ' as c_char) };

    // C: `seq_printf(m, "%c%c%c (%s)", ...)`.
    seq_print!(
        seq,
        "{}{}{} ({})",
        read_c as char,
        write_c as char,
        unblank_c as char,
        flags
    );

    if dev != 0 {
        // C: `seq_printf(m, " %4d:%d", MAJOR(dev), MINOR(dev))`.
        let major = (dev >> MINORBITS) as c_int;
        let minor = (dev & ((1 << MINORBITS) - 1)) as c_int;
        seq_print!(seq, " {:4}:{}", major, minor);
    }

    // SAFETY: `seq_putc` appends one byte to the live `seq_file`.
    unsafe { bindings::seq_putc(m, b'\n' as c_char) };

    0
}

/// `proc_consoles_init()` from the C file.
///
/// Runs once from the `fs_initcall()` that the C shell in `consoles.c` keeps
/// under `CONFIG_RUST`. The section keeps the C `__init` placement so the
/// function is freed after boot exactly like the C half.
#[no_mangle]
#[link_section = ".init.text"]
extern "C" fn proc_consoles_init() -> c_int {
    // SAFETY: `CONSOLES_OP` holds the four callbacks above and outlives the
    // registration; the name pointer is a static string and the ops pointer
    // points at the static table, both valid for the whole kernel lifetime.
    // `proc_create_seq_private()` with `state_size` 0 and `data` NULL is
    // `proc_create_seq(name, mode, parent, ops)` on the C side, which also
    // ignores its return value.
    unsafe {
        bindings::proc_create_seq_private(
            as_char_ptr_in_const_context(c_str!("consoles")),
            0,
            core::ptr::null_mut(),
            &raw const CONSOLES_OP,
            0,
            core::ptr::null_mut(),
        );
    }

    // The C half prints nothing; the line below is the runtime proof that the
    // Rust path executed (M5).
    pr_info!("registered /proc/consoles (Rust)\n");
    0
}
