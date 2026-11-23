// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the KUnit static stub (function redirection)
//! resource API, the C ABI facade for `lib/kunit/static_stub.c`.
//!
//! `lib/kunit/static_stub.c` cannot call the Rust API directly: it goes
//! through these `extern "C"` symbols, and it keeps doing so, because the
//! C file carries the `EXPORT_SYMBOL_GPL()`s.  With `CONFIG_RUST=n` the
//! original C implementation in `lib/kunit/static_stub.c` is used
//! instead, so a kernel without Rust support still links.
//!
//! The entry points mirror `__kunit_get_static_stub_address_impl()`
//! (lib/kunit/static_stub.c:32-49), `__kunit_activate_static_stub()`
//! (lib/kunit/static_stub.c:70-101) and `kunit_deactivate_static_stub()`
//! (lib/kunit/static_stub.c:50-68) of the baseline commit.  The `kunit`
//! and `kunit_resource` layouts come from bindgen: the C core allocates
//! and owns that memory, so the two sides cannot disagree on layout.  The
//! `KUNIT_STATIC_STUB_REDIRECT()` prologue, the `kunit_hooks` table and
//! the `kunit_activate_static_stub()` typechecking macro stay C in both
//! states and keep the ABI.
//!
//! The three facade symbols keep the automatic export from
//! `rust/Makefile`'s `rust_exports`, because `CONFIG_KUNIT` is
//! tristate: with `KUnit = m` the module must resolve the `*_rs`
//! symbols from the built-in `kernel.o` crate, the same way
//! `polynomial_calc_rs` does for the tristate `CONFIG_POLYNOMIAL`.  The
//! two internal resource callbacks are excluded from that export: they are
//! only passed as function pointers, never referenced across objects.
//!
//! # Divergence from C
//!
//! The assertion failures report `rust/kernel/kunit/static_stub.rs` as
//! the source location instead of `lib/kunit/static_stub.c`, and the
//! line numbers differ.  The message texts, operand spellings and the
//! assertion-then-abort sequence are identical.

use core::ffi::c_void;
use core::ptr::null_mut;

use crate::bindings;
use crate::str::CStr;
use crate::str::CStrExt as _;

/// The assertion source file recorded in `test->last_seen` and reported
/// on failure, standing in for the C `__FILE__` expansion.
static FILE: &CStr = c"rust/kernel/kunit/static_stub.rs";

/// Context for a static stub, stored in the resource data
/// (lib/kunit/static_stub.c:14-17, `struct kunit_static_stub_ctx`).
///
/// Only this module reads or writes it: the KUnit core treats resource
/// data as an opaque `void *`, so the layout is Rust-private.
#[repr(C)]
struct KunitStaticStubCtx {
    real_fn_addr: *mut c_void,
    replacement_addr: *mut c_void,
}

/// `__kunit_static_stub_resource_free()` (lib/kunit/static_stub.c:19-22):
/// the `free` callback for `kunit_alloc_resource()`.
///
/// The `_rs` name keeps the callback out of the `rust_exports`
/// automatic export: it is only passed as a function pointer.
#[unsafe(no_mangle)]
unsafe extern "C" fn __kunit_static_stub_resource_free_rs(res: *mut bindings::kunit_resource) {
    // SAFETY: the KUnit core calls this with the live resource it is
    // releasing; `res->data` holds the `KunitStaticStubCtx` allocated
    // by `__kunit_activate_static_stub_rs()`.  `kfree()` takes
    // ownership and the core drops the pointer afterwards.
    unsafe { bindings::kfree((*res).data) }
}

/// `__kunit_static_stub_resource_match()` (lib/kunit/static_stub.c:25-39):
/// the `match` callback for `kunit_find_resource()`, `match_data` is
/// the real function address.
///
/// The `_rs` name keeps the callback out of the `rust_exports`
/// automatic export: it is only passed as a function pointer.
#[unsafe(no_mangle)]
unsafe extern "C" fn __kunit_static_stub_resource_match_rs(
    _test: *mut bindings::kunit,
    res: *mut bindings::kunit_resource,
    match_real_fn_addr: *mut c_void,
) -> bool {
    // SAFETY: `res` belongs to `test`'s resource list; the KUnit core
    // calls the callback under the test's resource spinlock, so the fields
    // are stable for the duration of the callback.
    unsafe {
        // Reject any resource that is not a static stub resource, the same
        // `res->free` comparison as the C code.  `fn_addr_eq()` compares
        // the code pointers the way the C `!=` on function addresses does.
        let free_fn = __kunit_static_stub_resource_free_rs
            as unsafe extern "C" fn(*mut bindings::kunit_resource);
        let is_stub_resource = match (*res).free {
            Some(free) => core::ptr::fn_addr_eq(free, free_fn),
            None => false,
        };
        if !is_stub_resource {
            return false;
        }
        // The `free` check above guarantees the data is a
        // `KunitStaticStubCtx`.
        (*(*res).data.cast::<KunitStaticStubCtx>()).real_fn_addr == match_real_fn_addr
    }
}

/// `_KUNIT_SAVE_LOC()` (include/kunit/test.h): record the assertion site
/// in `test->last_seen`, mirroring the C `WRITE_ONCE()` pair.
unsafe fn static_stub_save_loc(test: *mut bindings::kunit, line: i32) {
    // SAFETY: `test` is a live test context per the entry point
    // contracts; the plain stores match what the C `WRITE_ONCE()`s
    // observe, the fields are only read at test end or abort.
    unsafe {
        (*test).last_seen.file = FILE.as_char_ptr();
        (*test).last_seen.line = line;
    }
}

/// `KUNIT_ASSERT_PTR_NE_MSG()` failure path (include/kunit/test.h
/// `KUNIT_BASE_BINARY_ASSERTION` + `_KUNIT_FAILED`): report the failed
/// pointer comparison through `kunit_binary_ptr_assert_format()` and
/// abort the test.
unsafe fn static_stub_assert_ptr_ne(
    test: *mut bindings::kunit,
    left: *const c_void,
    left_text: &'static CStr,
    line: i32,
    message: &'static CStr,
) -> ! {
    let text = bindings::kunit_binary_assert_text {
        operation: c"!=".as_char_ptr(),
        left_text: left_text.as_char_ptr(),
        right_text: c"NULL".as_char_ptr(),
    };
    let assertion = bindings::kunit_binary_ptr_assert {
        assert: bindings::kunit_assert {},
        text: &text,
        left_value: left,
        right_value: null_mut(),
    };
    let loc = bindings::kunit_loc {
        line,
        file: FILE.as_char_ptr(),
    };
    // SAFETY: `test` is a live test context; `loc` and `assertion`
    // are valid for this synchronous call; the format function and the
    // message string are static and null-terminated.
    unsafe {
        bindings::__kunit_do_failed_assertion(
            test,
            &loc,
            bindings::kunit_assert_type_KUNIT_ASSERTION,
            &assertion.assert,
            Some(bindings::kunit_binary_ptr_assert_format),
            message.as_char_ptr(),
        );
        // SAFETY: `test` is valid; `__kunit_abort()` does not return.
        bindings::__kunit_abort(test)
    }
}

/// `KUNIT_ASSERT_NOT_ERR_OR_NULL()` failure path (include/kunit/test.h
/// `KUNIT_PTR_NOT_ERR_OR_NULL_MSG_ASSERTION` + `_KUNIT_FAILED`): report
/// the bad pointer through `kunit_ptr_not_err_assert_format()` and abort
/// the test.  The C macro passes no message (`fmt = NULL`).
unsafe fn static_stub_assert_not_err_or_null(
    test: *mut bindings::kunit,
    value: *const c_void,
    text: &'static CStr,
    line: i32,
) -> ! {
    let assertion = bindings::kunit_ptr_not_err_assert {
        assert: bindings::kunit_assert {},
        text: text.as_char_ptr(),
        value,
    };
    let loc = bindings::kunit_loc {
        line,
        file: FILE.as_char_ptr(),
    };
    // SAFETY: as in `static_stub_assert_ptr_ne()`; the message format is
    // null exactly as the C `KUNIT_ASSERT_NOT_ERR_OR_NULL()` passes it.
    unsafe {
        bindings::__kunit_do_failed_assertion(
            test,
            &loc,
            bindings::kunit_assert_type_KUNIT_ASSERTION,
            &assertion.assert,
            Some(bindings::kunit_ptr_not_err_assert_format),
            core::ptr::null(),
        );
        // SAFETY: `test` is valid; `__kunit_abort()` does not return.
        bindings::__kunit_abort(test)
    }
}

/// `__kunit_get_static_stub_address_impl()`, C ABI entry point
/// (lib/kunit/static_stub.c:32-49), installed as
/// `kunit_hooks.get_static_stub_address` by `kunit_install_hooks()`.
///
/// Returns the replacement address for `real_fn_addr` if a stub is
/// active for the current test, `NULL` otherwise.
///
/// # Safety
///
/// `test` must point to a live test context and `real_fn_addr` must be
/// a function address, exactly as the C implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __kunit_get_static_stub_address_impl_rs(
    test: *mut bindings::kunit,
    real_fn_addr: *mut c_void,
) -> *mut c_void {
    // SAFETY: `test` is valid per the contract; the helper forwards to
    // `kunit_find_resource()`, which takes the resource reference under
    // the test's spinlock and calls our match callback.
    let res = unsafe {
        bindings::kunit_find_resource(
            test,
            Some(__kunit_static_stub_resource_match_rs),
            real_fn_addr,
        )
    };

    if res.is_null() {
        return null_mut();
    }

    // SAFETY: `res` is the matched static stub resource; the `free`
    // check in the match callback guarantees the data layout.
    let replacement = unsafe { (*(*res).data.cast::<KunitStaticStubCtx>()).replacement_addr };
    // SAFETY: releases the reference taken by `kunit_find_resource()`.
    unsafe { bindings::kunit_put_resource(res) };
    replacement
}

/// `kunit_deactivate_static_stub()`, C ABI entry point
/// (lib/kunit/static_stub.c:50-68).
///
/// Disables the redirection configured for `real_fn_addr`, aborting the
/// test if no such stub exists.
///
/// # Safety
///
/// `test` must point to a live test context and `real_fn_addr` must be
/// a function address, exactly as the C implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_deactivate_static_stub_rs(
    test: *mut bindings::kunit,
    real_fn_addr: *mut c_void,
) {
    // SAFETY: `test` is valid per the contract.
    unsafe {
        // KUNIT_ASSERT_PTR_NE_MSG(test, real_fn_addr, NULL,
        //     "Tried to deactivate a NULL stub.");
        static_stub_save_loc(test, line!() as i32);
        if real_fn_addr.is_null() {
            static_stub_assert_ptr_ne(
                test,
                real_fn_addr.cast_const(),
                c"real_fn_addr",
                line!() as i32,
                c"Tried to deactivate a NULL stub.",
            );
        }
    }

    // SAFETY: `test` is valid per the contract.
    let res = unsafe {
        bindings::kunit_find_resource(
            test,
            Some(__kunit_static_stub_resource_match_rs),
            real_fn_addr,
        )
    };

    // SAFETY: `test` is valid per the contract; `res` is either null or
    // a live resource of the test.
    unsafe {
        // KUNIT_ASSERT_PTR_NE_MSG(test, res, NULL,
        //     "Tried to deactivate a nonexistent stub.");
        static_stub_save_loc(test, line!() as i32);
        if res.is_null() {
            static_stub_assert_ptr_ne(
                test,
                res.cast::<c_void>().cast_const(),
                c"res",
                line!() as i32,
                c"Tried to deactivate a nonexistent stub.",
            );
        }
        // Free the stub.  We 'put' twice, as we got a reference from
        // kunit_find_resource().
        bindings::kunit_remove_resource(test, res);
        bindings::kunit_put_resource(res);
    }
}

/// `__kunit_activate_static_stub()`, C ABI entry point
/// (lib/kunit/static_stub.c:70-101), called through the
/// `kunit_activate_static_stub()` typechecking macro.
///
/// Replaces any existing stub for `real_fn_addr` with
/// `replacement_addr`, or creates one; a `NULL` replacement
/// deactivates the stub.
///
/// # Safety
///
/// `test` must point to a live test context and `real_fn_addr` /
/// `replacement_addr` must be function addresses, exactly as the C
/// implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __kunit_activate_static_stub_rs(
    test: *mut bindings::kunit,
    real_fn_addr: *mut c_void,
    replacement_addr: *mut c_void,
) {
    // SAFETY: `test` is valid per the contract.
    unsafe {
        // KUNIT_ASSERT_PTR_NE_MSG(test, real_fn_addr, NULL,
        //     "Tried to activate a stub for function NULL");
        static_stub_save_loc(test, line!() as i32);
        if real_fn_addr.is_null() {
            static_stub_assert_ptr_ne(
                test,
                real_fn_addr.cast_const(),
                c"real_fn_addr",
                line!() as i32,
                c"Tried to activate a stub for function NULL",
            );
        }
    }

    // If the replacement address is NULL, deactivate the stub.
    if replacement_addr.is_null() {
        // SAFETY: `test` is valid per the contract.
        unsafe { kunit_deactivate_static_stub_rs(test, real_fn_addr) };
        return;
    }

    // Look up any existing stubs for this function, and replace them.
    // SAFETY: `test` is valid per the contract.
    let res = unsafe {
        bindings::kunit_find_resource(
            test,
            Some(__kunit_static_stub_resource_match_rs),
            real_fn_addr,
        )
    };

    // SAFETY: the matched resource's data is a `KunitStaticStubCtx` per
    // the match callback's `free` check.
    unsafe {
        if !res.is_null() {
            (*(*res).data.cast::<KunitStaticStubCtx>()).replacement_addr = replacement_addr;

            // We got an extra reference from find_resource(), so put it.
            bindings::kunit_put_resource(res);
            return;
        }

        // SAFETY: `kmalloc()` returns either a valid allocation or a
        // negative errno pointer, mirroring the C `kmalloc_obj(*ctx)`.
        let ctx = bindings::kunit_kmalloc(
            core::mem::size_of::<KunitStaticStubCtx>(),
            bindings::GFP_KERNEL,
        )
        .cast::<KunitStaticStubCtx>();

        // KUNIT_ASSERT_NOT_ERR_OR_NULL(test, ctx);
        static_stub_save_loc(test, line!() as i32);
        if bindings::kunit_is_err_or_null(ctx.cast::<c_void>()) {
            static_stub_assert_not_err_or_null(
                test,
                ctx.cast::<c_void>().cast_const(),
                c"ctx",
                line!() as i32,
            );
        }

        // SAFETY: `ctx` is a valid allocation per the check above.
        (*ctx).real_fn_addr = real_fn_addr;
        (*ctx).replacement_addr = replacement_addr;
        // SAFETY: registers the resource with the KUnit core, which calls
        // the free callback at test end.  The C code ignores the return
        // value (lib/kunit/static_stub.c:97), so do we.
        let _ = bindings::kunit_alloc_resource(
            test,
            None,
            Some(__kunit_static_stub_resource_free_rs),
            bindings::GFP_KERNEL,
            ctx.cast::<c_void>(),
        );
    }
}
