// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the lock-debugging kill switch, the C ABI facade
//! for `lib/debug_locks.c`.
//!
//! The C file keeps the two globals of the unit, `debug_locks` and
//! `debug_locks_silent` (both `EXPORT_SYMBOL_GPL()`ed), because the
//! lockdep core and thirty-six other C consumer files touch them directly: the
//! `__debug_locks_off()` inline in `include/linux/debug_locks.h`
//! exchanges `debug_locks` through `xchg()`, `lockdep_reset()` writes
//! it back to 1 and `DEBUG_LOCKS_WARN_ON()` reads both.  With
//! `CONFIG_RUST=y` the C file forwards `debug_locks_off()` to the
//! `debug_locks_off_rs()` symbol below, so the export shell stays the ABI
//! owner in both states.  With `CONFIG_RUST=n` the original C
//! implementation below the `#else` is used instead, so a kernel without
//! Rust support still links.
//!
//! The single entry point mirrors `debug_locks_off()`
//! (lib/debug_locks.c:39): read `debug_locks`, and only when it is
//! non-zero clear it through the same `xchg()` the C baseline uses.  The
//! exchange lives in the `rust_helper_debug_locks_xchg_off()` helper in
//! `rust/helpers/debug_locks.c`, because `__debug_locks_off()` is a
//! `static __always_inline` that no C object instantiates, so bindgen
//! does not emit a callable symbol for it.  `console_verbose()` is the
//! same exported printk symbol the C baseline calls.
//!
//! # Removal path
//!
//! The C implementation can be deleted once the consumers no longer
//! reference it in the `CONFIG_RUST=n` configuration:
//!
//! 1. No call sites left: `git grep -nw 'debug_locks_off' -- '*.c' '*.h'`
//!    must show only the declaration in `include/linux/debug_locks.h`, the
//!    forwarder in `lib/debug_locks.c` and the `#else` fallback itself.
//! 2. The transitional `_rs` name is gone: `git grep -n
//!    'debug_locks_off_rs' -- rust/ lib/ include/` must print nothing, and
//!    the transition-symbol registry entry is removed.
//! 3. The two globals stay C-owned until their direct consumers migrate to
//!    accessors: `git grep -nwE 'debug_locks(_silent)?' -- '*.c' '*.h'`
//!    shows the thirty-six other C consumer files at the time of writing
//!    (the lockdep core, the trap dump
//!    paths and the spinlock/rwsem debug code); relocating the storage to
//!    Rust requires converting them all, which is out of scope for this
//!    unit.
//! 4. Module ABI: if out-of-tree modules still use the symbols, switch the
//!    function to `#[export]` before deleting the C file so the GPL-only
//!    exports in ksymtab survive the deletion.
//!
//! # Divergence from C
//!
//! None.  The control flow, the evaluation order and the operands are
//! identical to the C baseline: both read `debug_locks`, conditionally
//! perform the same `xchg`, read `debug_locks_silent`, call
//! `console_verbose()` and return the same values.  There is no
//! allocation, locking or WARN path on either side.

use core::ffi::c_int;

use crate::bindings;

/// `debug_locks_off()` (lib/debug_locks.c:39): turn off all lock debugging.
///
/// The decision chain mirrors the C baseline value for value: only when
/// `debug_locks` is non-zero is the exchange performed, and the console is
/// only made verbose when the exchange saw the flag still set and
/// `debug_locks_silent` is clear.
///
/// # Safety
///
/// There are no safety requirements on the caller; any context is valid.
/// The `bindings` accesses below mirror the C baseline's own accesses to
/// the same C-owned globals and exported symbol, so no synchronization is
/// added or removed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn debug_locks_off_rs() -> c_int {
    // SAFETY: `debug_locks` and `debug_locks_silent` are C-owned `int`
    // globals (lib/debug_locks.c) whose accesses here repeat the C
    // baseline's own patterns: the reads are the same plain loads, and
    // `debug_locks_xchg_off()` performs the same `xchg(&debug_locks, 0)`
    // through the `__rust_helper` bridge.
    if unsafe { bindings::debug_locks != 0 && bindings::debug_locks_xchg_off() != 0 } {
        if unsafe { bindings::debug_locks_silent == 0 } {
            // SAFETY: `console_verbose()` only raises the console loglevel
            // for the current context; it has no safety requirements.
            unsafe { bindings::console_verbose() };
            return 1;
        }
    }
    0
}
