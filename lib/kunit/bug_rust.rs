// SPDX-License-Identifier: GPL-2.0

//! `CONFIG_RUST=y` implementation of the KUnit warning-suppression unit in
//! `lib/kunit/bug.c`.
//!
//! `lib/kunit/bug.c` keeps the `EXPORT_SYMBOL_GPL()`s in every state and
//! forwards them to the `*_rs` C ABI symbols below; with `CONFIG_RUST=n`
//! (or KUnit built as a module) the original C implementation in that file is
//! used instead, so a kernel without Rust support still links.  The
//! suppression list head and its spinlock stay in C (their `LIST_HEAD()`
//! and `DEFINE_SPINLOCK()` initializers have no Rust equivalent) and are
//! reached through the two accessors declared in
//! `rust/bindings/bindings_helper.h`.

use core::ffi::{c_int, c_void};
use core::ptr::null_mut;

use kernel::bindings;
use kernel::container_of;

/// `struct kunit_suppressed_warning` from `lib/kunit/bug.c`, mirrored
/// field for field.  The layout matters only within this file: no C code
/// dereferences the handle under `CONFIG_RUST=y`, and the offsets below are
/// pinned against the C struct so the two halves cannot silently drift.
#[repr(C)]
struct SuppressWarning {
    node: bindings::list_head,
    task: *mut bindings::task_struct,
    test: *mut bindings::kunit,
    counter: bindings::atomic_t,
}

// Pin the mirror against the C layout (G2): struct kunit_suppressed_warning
// in lib/kunit/bug.c is { list_head; task_struct *; kunit *; atomic_t } on
// 64-bit x86, i.e. offsets 0/16/24/32 and size 40.
const _: () = {
    assert!(core::mem::offset_of!(SuppressWarning, node) == 0);
    assert!(core::mem::offset_of!(SuppressWarning, task) == 16);
    assert!(core::mem::offset_of!(SuppressWarning, test) == 24);
    assert!(core::mem::offset_of!(SuppressWarning, counter) == 32);
    assert!(core::mem::size_of::<SuppressWarning>() == 40);
};

/// `__FILE__` as reported by the C `KUNIT_FAIL()` call sites, so the
/// two states print the same location.
static FILE: &kernel::str::CStr = kernel::c_str!("lib/kunit/bug.c");

/// `KUNIT_FAIL()` from `include/kunit/test.h`, replicated for the Rust
/// half: it reports a failed `KUNIT_EXPECTATION` through
/// `kunit_fail_assert_format()` with the message as the first `printf`
/// argument, exactly like the `KUNIT_FAIL_ASSERTION()` expansion.
///
/// # Safety
///
/// `test` must be a valid `struct kunit` of the currently running test.
unsafe fn kunit_fail(test: *mut bindings::kunit, line: c_int, msg: &'static kernel::str::CStr) {
    let loc = bindings::kunit_loc {
        line,
        file: kernel::str::as_char_ptr_in_const_context(FILE),
    };
    let fail = bindings::kunit_fail_assert {
        assert: bindings::kunit_assert {},
    };

    // SAFETY: `_KUNIT_SAVE_LOC()` from include/kunit/test.h runs before
    // `_KUNIT_FAILED()`; WRITE_ONCE() is mirrored by volatile stores so the
    // try-catch "last line seen" diagnostic reports the failing location.
    unsafe {
        core::ptr::write_volatile(
            &raw mut (*test).last_seen.file,
            kernel::str::as_char_ptr_in_const_context(FILE),
        );
        core::ptr::write_volatile(&raw mut (*test).last_seen.line, line);
    }

    // SAFETY: mirrors the C macro: `loc` and `fail` are stack values alive
    // for the call, the two strings are null-terminated, and the variadic
    // call passes `msg` as the `fmt` argument.
    unsafe {
        bindings::__kunit_do_failed_assertion(
            test,
            &loc,
            bindings::kunit_assert_type_KUNIT_EXPECTATION,
            &fail.assert,
            Some(bindings::kunit_fail_assert_format),
            kernel::str::as_char_ptr_in_const_context(msg),
        );
    }
}

/// `kunit_suppress_warning_remove()` from `lib/kunit/bug.c`, the deferred
/// cleanup action installed with `kunit_add_action_or_reset()`.  It is the
/// same function pointer for add and release, as
/// `kunit_release_action()` matches on the pair.
unsafe extern "C" fn suppress_warning_cleanup(ctx: *mut c_void) {
    // SAFETY: `ctx` is a `SuppressWarning` allocated by
    // `kunit_start_suppress_warning_rs()`, still owned by the action.
    let w = ctx.cast::<SuppressWarning>();
    // The real helper binding takes usize for the flags (-fno-builtin maps
    // unsigned long to usize); c_ulong is the same width but a distinct type.
    let mut flags: usize = 0;

    // SAFETY: the list and lock come from the C side accessors and are live
    // for the whole kernel lifetime; the lock pairing mirrors
    // kunit_suppress_warning_remove() in lib/kunit/bug.c.
    unsafe {
        bindings::spin_lock_irqsave(bindings::kunit_suppress_warnings_lock(), &mut flags);
        bindings::list_del_rcu(&raw mut (*w).node);
        bindings::spin_unlock_irqrestore(bindings::kunit_suppress_warnings_lock(), flags);
        bindings::put_task_struct((*w).task);
    }
}

/// `kunit_has_active_suppress_warning()`, C ABI entry point, see
/// `include/kunit/test.h`.
#[no_mangle]
pub unsafe extern "C" fn kunit_has_active_suppress_warning_rs() -> bool {
    // SAFETY: reads only the static list under the RCU read lock.
    unsafe { __kunit_is_suppressed_warning_impl_rs(false) }
}

/// `kunit_start_suppress_warning()`, C ABI entry point, see
/// `include/kunit/test.h`.
///
/// Returns an opaque handle on success, or `NULL` after failing the test
/// with `KUNIT_FAIL()`, like the C side.
#[no_mangle]
pub unsafe extern "C" fn kunit_start_suppress_warning_rs(
    test: *mut bindings::kunit,
) -> *mut c_void {
    // SAFETY: as in the C implementation.
    if unsafe { __kunit_is_suppressed_warning_impl_rs(false) } {
        // SAFETY: `test` is the current test context.
        unsafe {
            kunit_fail(
                test,
                56,
                kernel::c_str!("Another suppression block is already active"),
            )
        };
        return null_mut();
    }

    // SAFETY: `kunit_kzalloc()` is the C helper wrapping the
    // kunit_kzalloc() inline (which adds __GFP_ZERO itself, like the C
    // call site); `test` must be a valid test context.
    let w = unsafe {
        bindings::kunit_kzalloc(
            test,
            core::mem::size_of::<SuppressWarning>(),
            bindings::GFP_KERNEL,
        )
    }
    .cast::<SuppressWarning>();
    if w.is_null() {
        // SAFETY: `test` is the current test context.
        unsafe {
            kunit_fail(
                test,
                62,
                kernel::c_str!("Failed to allocate suppression handle."),
            )
        };
        return null_mut();
    }

    // SAFETY: `w` is a freshly zeroed, exclusive allocation; the task ref
    // mirrors the C `w->task = get_task_struct(current)` (the C helper
    // wrapping get_task_struct() returns nothing, like the C function).
    let cur = unsafe { bindings::get_current() };
    unsafe {
        bindings::get_task_struct(cur);
        (*w).task = cur;
        (*w).test = test;
    }

    // The real helper binding takes usize for the flags (-fno-builtin maps
    // unsigned long to usize); c_ulong is the same width but a distinct type.
    let mut flags: usize = 0;
    // SAFETY: the lock/list accessors and the add under the lock mirror
    // kunit_start_suppress_warning() in lib/kunit/bug.c.
    unsafe {
        bindings::spin_lock_irqsave(bindings::kunit_suppress_warnings_lock(), &mut flags);
        bindings::list_add_rcu(&raw mut (*w).node, bindings::kunit_suppress_warnings_list());
        bindings::spin_unlock_irqrestore(bindings::kunit_suppress_warnings_lock(), flags);
    }

    // SAFETY: `suppress_warning_cleanup` takes ownership of `w` on success
    // and is the same function pointer used by kunit_end_suppress_warning().
    let ret = unsafe {
        bindings::kunit_add_action_or_reset(test, Some(suppress_warning_cleanup), w.cast())
    };
    if ret != 0 {
        // SAFETY: `test` is the current test context.
        unsafe {
            kunit_fail(
                test,
                76,
                kernel::c_str!("Failed to add suppression cleanup action."),
            )
        };
        return null_mut();
    }

    w.cast()
}

/// `kunit_end_suppress_warning()`, C ABI entry point, see
/// `include/kunit/test.h`.
#[no_mangle]
pub unsafe extern "C" fn kunit_end_suppress_warning_rs(test: *mut bindings::kunit, w: *mut c_void) {
    if w.is_null() {
        return;
    }

    // SAFETY: `w` is a live suppression handle and `suppress_warning_cleanup`
    // is the action that was installed for it.
    unsafe {
        bindings::kunit_release_action(test, Some(suppress_warning_cleanup), w);
    }
}

/// `__kunit_suppress_auto_cleanup()`, C ABI entry point, see
/// `include/kunit/test.h`.
#[no_mangle]
pub unsafe extern "C" fn __kunit_suppress_auto_cleanup_rs(wp: *mut *mut c_void) {
    // SAFETY: `wp` is the address of a caller-owned handle slot.
    let w = unsafe { *wp };
    if w.is_null() {
        return;
    }

    // SAFETY: `w` is a live handle; reading its `test` field mirrors the C
    // `(*wp)->test` dereference.
    let test = unsafe { (*(w.cast::<SuppressWarning>())).test };
    // SAFETY: as in kunit_end_suppress_warning_rs().
    unsafe { kunit_end_suppress_warning_rs(test, w) };
}

/// `kunit_suppressed_warning_count()`, C ABI entry point, see
/// `include/kunit/test.h`.
#[no_mangle]
pub unsafe extern "C" fn kunit_suppressed_warning_count_rs(w: *mut c_void) -> c_int {
    if w.is_null() {
        return 0;
    }

    // SAFETY: `w` is a live handle; atomic_read() is the C helper wrapping
    // the atomic_read() inline.
    unsafe { bindings::atomic_read(&raw const (*(w.cast::<SuppressWarning>())).counter) }
}

/// `__kunit_is_suppressed_warning_impl()`, C ABI entry point, see
/// `lib/kunit/hooks-impl.h`.
#[no_mangle]
pub unsafe extern "C" fn __kunit_is_suppressed_warning_impl_rs(count: bool) -> bool {
    // SAFETY: the list head lives for the whole kernel lifetime; the RCU
    // read lock serializes against list_del_rcu().
    let list = unsafe { bindings::kunit_suppress_warnings_list() };
    let current = unsafe { bindings::get_current() };

    // SAFETY: guard(rcu)() in the C implementation.
    unsafe { bindings::rcu_read_lock() };
    // SAFETY: reads the list under the RCU read lock, like
    // list_for_each_entry_rcu() in the C implementation.
    let mut node = unsafe { (*list).next };
    while node != list {
        // SAFETY: `node` is the `node` member of a registered
        // `SuppressWarning` (it came from the list head or a previous
        // `node.next` of a registered entry).
        let w = unsafe { container_of!(node, SuppressWarning, node) };
        // SAFETY: `w` is a registered entry; the task pointer compare
        // mirrors the C `w->task == current`.
        if unsafe { (*w).task == current } {
            if count {
                // SAFETY: atomic_inc() mirrors the C counter bump.
                unsafe { bindings::atomic_inc(&raw mut (*w).counter) };
            }
            // SAFETY: pairs with rcu_read_lock() above.
            unsafe { bindings::rcu_read_unlock() };
            return true;
        }
        // SAFETY: `node.next` is read under the RCU read lock.
        node = unsafe { (*node).next };
    }
    // SAFETY: pairs with rcu_read_lock() above.
    unsafe { bindings::rcu_read_unlock() };

    false
}
