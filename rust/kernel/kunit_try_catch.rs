// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the KUnit try/catch machinery, the C ABI facade
//! for `lib/kunit/try-catch.c`.
//!
//! `lib/kunit/try-catch.c` cannot call the Rust API directly: it goes
//! through these `extern "C"` symbols, and it keeps doing so, because the
//! C file carries the `EXPORT_SYMBOL_GPL()`s. With `CONFIG_RUST=n` the
//! original C implementation in `lib/kunit/try-catch.c` is used instead,
//! so a kernel without Rust support still links.
//!
//! The module is compiled only under `#[cfg(CONFIG_KUNIT)]` (see
//! `rust/kernel/lib.rs`): the `kunit_err()` helpers it calls live in
//! `rust/helpers/kunit.c`, which is gated on `CONFIG_KUNIT` together with
//! the rest of the KUnit helpers, and with `CONFIG_KUNIT=n` no
//! `kunit.ko` forwarder exists to reference the entry points.
//!
//! `CONFIG_KUNIT` is tristate, so both entry points keep the automatic
//! GPL export (the `rust_exports` denylist in `rust/Makefile` does not
//! name them), the same deliberate tristate exception as
//! `polynomial_calc_rs`: when `CONFIG_KUNIT=m` the C forwarder lives in
//! `kunit.ko` and references these symbols built into vmlinux, which the
//! automatic export (and its CRC under the B-route MODVERSIONS build)
//! resolves.
//!
//! The two entry points mirror `kunit_try_catch_throw()`
//! (lib/kunit/try-catch.c:16-21) and `kunit_try_catch_run()`
//! (lib/kunit/try-catch.c:31-88) of the baseline commit. The
//! `struct kunit_try_catch` layout comes from bindgen
//! (`include/kunit/try-catch.h`): the C side writes the struct fields
//! through `kunit_try_catch_init()` (`lib/kunit/try-catch-impl.h`), so
//! the two sides cannot disagree on layout. The header inlines stay C in
//! both states and keep the ABI.
//!
//! # Divergence from C
//!
//! The trailing `else if (exit_code)` of the C implementation is spelled
//! `else` here: the branch is only reached when `exit_code` is
//! nonzero, so the two conditions are identical. The C implementation
//! narrows the `wait_for_completion_timeout()` result into an `int`;
//! this side keeps the `unsigned long` return type, but only
//! `== 0` is observed and every timeout the C side stores fits in an
//! `int`, so the two are indistinguishable.
//!
//! # Removal path
//!
//! The C implementation can be deleted once every consumer below is
//! migrated. Each criterion is rerunnable on the tree:
//!
//! 1. No real call sites left: `git grep -nwF -e kunit_try_catch_run -e
//!    kunit_try_catch_throw -e kunit_try_catch_init -e
//!    kunit_try_catch_get_result -- '*.c' '*.h'` must show only
//!    `lib/kunit/`, `include/kunit/` and pure comment or doc mentions.
//!    Current: `lib/kunit/test.c` (8 lines) plus
//!    `lib/kunit/kunit-test.c` (7 lines), the inline
//!    `kunit_try_catch_init()`/`kunit_try_catch_get_result()` header
//!    helpers, the `kunit_skip()` macro in `include/kunit/test.h`,
//!    the `BTF_ID(func, kunit_try_catch_throw)` registration in
//!    `kernel/bpf/verifier.c`, and the
//!    `NORETURN(kunit_try_catch_throw)` entry in
//!    `tools/objtool/noreturns.h` (all reference the C ABI names, which
//!    the shell keeps in both states).
//! 2. The object is no longer built: `git grep -n 'try-catch.o' --
//!    lib/kunit/Makefile` must print nothing (currently a member of the
//!    `kunit-objs` composite at lib/kunit/Makefile:9).
//! 3. The transitional `_rs` names are gone:
//!    `git grep -n 'kunit_try_catch_.*_rs' -- rust/ lib/` must print
//!    nothing, and the transition-symbol registry entries are removed.
//! 4. Module ABI: if out-of-tree modules still use the symbols, switch
//!    the functions to `#[export]` before deleting the C file so the
//!    GPL-only export in ksymtab survives the deletion.

use core::ffi::{c_int, c_void};

use crate::bindings;

/// `kunit_generic_run_threadfn_adapter()` in the C file: the body a test
/// thread runs. Starts with `try_result = -EINTR`, calls the `try`
/// callback and, if the callback returned without throwing, resets the
/// result to zero.
unsafe extern "C" fn kunit_generic_run_threadfn_adapter(data: *mut c_void) -> c_int {
    // SAFETY: `data` points at the `kunit_try_catch` the thread was
    // created with; the struct outlives the thread because the runner
    // waits for the exit completion before returning.
    let try_catch = data.cast::<bindings::kunit_try_catch>();

    unsafe { (*try_catch).try_result = -(bindings::EINTR as c_int) };
    // `try` is set by `kunit_try_catch_init()` before `run` is
    // called, so a `None` here can only mean a C-side misuse that the C
    // implementation would crash on the same way.
    let try_fn = unsafe { (*try_catch).try_ }.expect("`try` set by `kunit_try_catch_init()`");
    // SAFETY: `context` was stored by the runner and is exactly the
    // pointer the C side hands to the callback.
    unsafe { try_fn((*try_catch).context) };
    if unsafe { (*try_catch).try_result } == -(bindings::EINTR as c_int) {
        unsafe { (*try_catch).try_result = 0 };
    }

    0
}

/// Calls the `catch` callback, the shared tail of the error paths of
/// `kunit_try_catch_run()`.
///
/// # Safety
///
/// `try_catch` must point at a live `kunit_try_catch` whose `catch`
/// callback was set by `kunit_try_catch_init()`.
unsafe fn run_catch(try_catch: *mut bindings::kunit_try_catch) {
    // SAFETY: per the caller contract.
    let catch_fn = unsafe { (*try_catch).catch }.expect("`catch` set by `kunit_try_catch_init()`");
    // SAFETY: `context` was stored by the runner; the callback receives
    // exactly the pointer the C side would hand it.
    unsafe { catch_fn((*try_catch).context) };
}

/// `kunit_try_catch_throw()` in the C file: abort the current test from
/// within the `try` callback. Sets the result to `-EFAULT` and
/// terminates the calling kthread.
///
/// # Safety
///
/// `try_catch` must point at the live `kunit_try_catch` of the
/// running test, and it must be called from the test thread only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_try_catch_throw_rs(try_catch: *mut bindings::kunit_try_catch) -> ! {
    // SAFETY: `try_catch` points at the live struct of the running test;
    // the caller is the test thread itself, which owns the struct until it
    // exits.
    unsafe { (*try_catch).try_result = -(bindings::EFAULT as c_int) };
    // SAFETY: `do_exit()` is the body of `kthread_exit()`; `0` is
    // the exit code the C side passes. It never returns.
    unsafe { bindings::do_exit(0) };
}

/// `kunit_try_catch_run()` in the C file: run the `try` callback in a
/// fresh kthread and wait for its completion; on failure, report through
/// the C `kunit_err()` helpers and run the `catch` callback.
///
/// # Safety
///
/// `try_catch` must point at a `kunit_try_catch` whose `test`,
/// `try`, `catch` and `timeout` fields were set by
/// `kunit_try_catch_init()`, and it must stay valid for the whole call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_try_catch_run_rs(
    try_catch: *mut bindings::kunit_try_catch,
    context: *mut c_void,
) {
    // SAFETY: `try_catch` points at the live struct of the running test,
    // as the C implementation requires. The struct is shared with the test
    // thread, so every field access goes through the raw pointer and no
    // reference is ever created; all cross-thread ordering comes from the
    // completion, exactly as in C.
    let test = unsafe { (*try_catch).test };

    unsafe {
        (*try_catch).context = context;
        (*try_catch).try_result = 0;
    }

    // SAFETY: `kunit_generic_run_threadfn_adapter` matches the
    // `int (*)(void *)` threadfn type, and `try_catch` outlives the
    // thread. The name is a static NUL-terminated string without '%'
    // conversions, so the `kthread_create()` format string is safe.
    let task = unsafe {
        bindings::kthread_create(
            Some(kunit_generic_run_threadfn_adapter as unsafe extern "C" fn(*mut c_void) -> c_int),
            try_catch.cast::<c_void>(),
            c"kunit_try_catch_thread".as_ptr().cast::<u8>(),
        )
    };

    if unsafe { bindings::IS_ERR(task.cast::<c_void>()) } {
        unsafe { (*try_catch).try_result = bindings::PTR_ERR(task.cast::<c_void>()) as c_int };
        // SAFETY: per `run_catch`'s contract; `catch` was set by
        // `kunit_try_catch_init()`.
        unsafe { run_catch(try_catch) };
        return;
    }

    // SAFETY: `task` is the freshly created thread's `task_struct`; the
    // reference taken mirrors the C implementation and keeps the thread
    // alive until the `put_task_struct()` below.
    unsafe { bindings::get_task_struct(task) };
    // SAFETY: `task` is alive (reference held above). `vfork_done` is
    // the kthread's exit completion; the copy is taken before wake-up and
    // waited on after, closing the race the C side fixed in commit
    // 1eb69ded805103 ("kunit: Fix race condition in try-catch completion").
    let task_done = unsafe { (*task).vfork_done };
    // SAFETY: `task` is alive; this starts the parked kthread, exactly
    // like the C implementation.
    unsafe { bindings::wake_up_process(task) };

    // SAFETY: `task_done` is the completion the thread fires when it
    // exits; `timeout` is the `unsigned long` jiffies value stored by
    // `kunit_try_catch_init()`.
    let time_remaining =
        unsafe { bindings::wait_for_completion_timeout(task_done, (*try_catch).timeout) };
    if time_remaining == 0 {
        unsafe { (*try_catch).try_result = -(bindings::ETIMEDOUT as c_int) };
        // SAFETY: `task` is alive thanks to the held reference; this
        // waits for the thread to exit, as in the C timeout path.
        unsafe { bindings::kthread_stop(task) };
    }

    // SAFETY: releases the reference taken by `get_task_struct()`.
    unsafe { bindings::put_task_struct(task) };

    let exit_code = unsafe { (*try_catch).try_result };

    if exit_code == 0 {
        return;
    }

    // The C implementation spells this final branch `else if
    // (exit_code)`, which is `else` here because this point is only
    // reached with a nonzero `exit_code`.
    if exit_code == -(bindings::EFAULT as c_int) {
        unsafe { (*try_catch).try_result = 0 };
    } else if exit_code == -(bindings::EINTR as c_int) {
        // SAFETY: `test` was stored by `kunit_try_catch_init()`; the
        // thread that wrote `last_seen` has exited by now (the completion
        // fired or was timed out with `kthread_stop()`), so the read is
        // not racing.
        let (file, line) = unsafe { ((*test).last_seen.file, (*test).last_seen.line) };
        if file.is_null() {
            // SAFETY: `test` is valid; the helper prints through the
            // exact C `kunit_err()` call.
            unsafe { bindings::kunit_try_catch_fault(test) };
        } else {
            // SAFETY: `test` is valid and `file` is the NUL-terminated
            // string the C side saved; the helper prints through the exact
            // C `kunit_err()` call.
            unsafe { bindings::kunit_try_catch_fault_loc(test, file, line) };
        }
    } else if exit_code == -(bindings::ETIMEDOUT as c_int) {
        // SAFETY: as above; the helper prints the C "try timed out" line.
        unsafe { bindings::kunit_try_catch_timeout(test) };
    } else {
        // SAFETY: as above; the helper prints the C "Unknown error" line.
        unsafe { bindings::kunit_try_catch_unknown(test, exit_code) };
    }

    // SAFETY: per `run_catch`'s contract; `catch` was set by
    // `kunit_try_catch_init()`.
    unsafe { run_catch(try_catch) };
}
