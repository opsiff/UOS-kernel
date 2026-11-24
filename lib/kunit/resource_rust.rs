// SPDX-License-Identifier: GPL-2.0

//! Rust half of the KUnit resource manager (`lib/kunit/resource.c`).
//!
//! `lib/kunit/resource.c` keeps the seven `EXPORT_SYMBOL_GPL()`s in
//! every state and forwards them to the `*_rs` C ABI symbols below when
//! `CONFIG_RUST` is enabled; with `CONFIG_RUST=n` the original C
//! implementation in that file is used instead, so a kernel without Rust
//! support still links.  The Rust object is linked into the same
//! `kunit.o` / `kunit.ko` as `resource.o`
//! (`lib/kunit/user_alloc_rust.rs` precedent), so both the built-in and
//! the module configuration run the Rust half.
//!
//! The deferred-action bookkeeping keeps the same shape as C: an action
//! is a `kunit_resource` whose `free` callback runs the stored
//! function, so `kunit_remove_action()` and `kunit_release_action()`
//! locate it with the same function-plus-context pair match.
//! `kunit_find_resource()` and `kunit_put_resource()` are static
//! inlines in `include/kunit/resource.h`, so they are reached through
//! the C helpers in `rust/helpers/kunit.c`.

use core::ffi::{c_int, c_void};

use kernel::alloc::flags::GFP_KERNEL;
use kernel::alloc::KBox;
use kernel::bindings;
use kernel::container_of;
use kernel::error::code::{ENOENT, ENOMEM};

/// `__FILE__` as reported by the C `KUNIT_ASSERT_NOT_NULL_MSG()` call
/// site, so the two states print the same location.
static FILE: &kernel::str::CStr = kernel::c_str!("lib/kunit/resource.c");

/// `__LINE__` of the same call site in the baseline
/// `lib/kunit/resource.c` (the C shell keeps the original
/// implementation at its pre-Rust line numbers, so the value is
/// identical in both states).
const NULL_ACTION_LINE: c_int = 99;

/// `struct kunit_action_ctx` of `lib/kunit/resource.c`, mirrored
/// field for field.  The struct is private to that file, so bindgen
/// cannot see it; the layout matters because C hands back pointers to
/// the embedded `kunit_resource` and `kunit_find_resource()` calls the
/// match callback with them.
#[repr(C)]
struct KUnitActionCtx {
    res: bindings::kunit_resource,
    func: bindings::kunit_action_t,
    ctx: *mut c_void,
}

// Pin the mirror against the C layout: struct kunit_action_ctx in
// lib/kunit/resource.c is { kunit_resource; kunit_action_t *; void * },
// with the embedded resource at offset 0 (the container_of() premise of
// __kunit_action_free() and __kunit_action_match()).
const _: () = {
    assert!(core::mem::offset_of!(KUnitActionCtx, res) == 0);
    assert!(
        core::mem::offset_of!(KUnitActionCtx, func)
            == core::mem::size_of::<bindings::kunit_resource>()
    );
    assert!(
        core::mem::offset_of!(KUnitActionCtx, ctx)
            == core::mem::size_of::<bindings::kunit_resource>()
                + core::mem::size_of::<bindings::kunit_action_t>()
    );
};

/// `__kunit_action_free()` of `lib/kunit/resource.c`: the `free`
/// callback installed by `kunit_add_action()`.  It runs the stored
/// function with the stored context; KUnit frees the `kunit_action_ctx`
/// itself afterwards through `should_kfree`.
unsafe extern "C" fn action_free(res: *mut bindings::kunit_resource) {
    // SAFETY: `res` was installed by `kunit_add_action()` and still
    // points at the embedded resource of a live `KUnitActionCtx`; the
    // `container_of()` premise is the layout pin above.
    let action_ctx = unsafe { container_of!(res, KUnitActionCtx, res) };
    let func = unsafe { (*action_ctx).func };
    let ctx = unsafe { (*action_ctx).ctx };

    // A NULL action aborts the test in `kunit_add_action()` before the
    // resource is added, so `func` is always `Some` here; C
    // dereferences the function pointer unconditionally.
    if let Some(func) = func {
        // SAFETY: same contract as C's `action_ctx->func(action_ctx->ctx)`.
        unsafe { func(ctx) };
    }
}

/// Text pieces of the `KUNIT_BINARY_PTR_ASSERTION` replication below,
/// kept in statics so the pointers stay valid like C string literals.
static ASSERT_OP: &kernel::str::CStr = kernel::c_str!("!=");
static ASSERT_LEFT: &kernel::str::CStr = kernel::c_str!("action");
static ASSERT_RIGHT: &kernel::str::CStr = kernel::c_str!("NULL");
static ASSERT_MSG: &kernel::str::CStr = kernel::c_str!("Tried to action a NULL function!");

/// Wrapper that makes the raw string pointers of
/// `kunit_binary_assert_text` shareable in the static below.
struct AssertText(bindings::kunit_binary_assert_text);

// SAFETY: the static is initialized once with pointers to the `'static`
// NUL-terminated string statics above and is only ever read afterwards
// (the assert formatter copies what it needs from the pointed-to text).
unsafe impl Sync for AssertText {}

static ASSERT_TEXT: AssertText = AssertText(bindings::kunit_binary_assert_text {
    operation: kernel::str::as_char_ptr_in_const_context(ASSERT_OP),
    left_text: kernel::str::as_char_ptr_in_const_context(ASSERT_LEFT),
    right_text: kernel::str::as_char_ptr_in_const_context(ASSERT_RIGHT),
});

/// `_KUNIT_FAILED()` half of the
/// `KUNIT_ASSERT_NOT_NULL_MSG(test, action, "Tried to action a NULL
/// function!")` macro of `lib/kunit/resource.c`: it reports a failed
/// `KUNIT_ASSERTION` through `__kunit_do_failed_assertion()` and
/// aborts the current test case.  The `_KUNIT_SAVE_LOC()` half lives
/// in `kunit_add_action()`, because the C macro runs it on every call,
/// not only on failure.
///
/// # Safety
///
/// `test` must be a valid `struct kunit` of the currently running
/// test.
unsafe fn fail_null_action(test: *mut bindings::kunit) {
    let loc = bindings::kunit_loc {
        line: NULL_ACTION_LINE,
        file: kernel::str::as_char_ptr_in_const_context(FILE),
    };
    let assertion = bindings::kunit_binary_ptr_assert {
        assert: bindings::kunit_assert {},
        // `action` is NULL on this path, the two values the C macro
        // stringifies as "action" and "NULL".
        text: &ASSERT_TEXT.0,
        left_value: core::ptr::null(),
        right_value: core::ptr::null(),
    };

    // SAFETY: mirrors the C macro: `loc` and `assertion` are stack
    // values alive for the call, the format strings are NUL-terminated,
    // and the variadic call passes `ASSERT_MSG` as the `fmt` argument
    // with no varargs.  `__kunit_abort()` aborts the current test case
    // and does not return.
    unsafe {
        bindings::__kunit_do_failed_assertion(
            test,
            &loc,
            bindings::kunit_assert_type_KUNIT_ASSERTION,
            &assertion.assert,
            Some(bindings::kunit_binary_ptr_assert_format),
            kernel::str::as_char_ptr_in_const_context(ASSERT_MSG),
        );
        bindings::__kunit_abort(test);
    }
}

/// `__kunit_add_resource()` of `lib/kunit/resource.c`, C ABI entry
/// point, see `include/kunit/resource.h`.
///
/// # Safety
///
/// `test`, `init`, `free`, `res` and `data` obey the same
/// contract as the C function; `init` receives `res` and `data`
/// and writes `res->data`.
#[unsafe(export_name = "__kunit_add_resource_rs")]
pub unsafe extern "C" fn kunit_add_resource(
    test: *mut bindings::kunit,
    init: bindings::kunit_resource_init_t,
    free: bindings::kunit_resource_free_t,
    res: *mut bindings::kunit_resource,
    data: *mut c_void,
) -> c_int {
    // SAFETY: `res` is the caller-owned resource; storing the free
    // callback and initializing the refcount mirrors the C body.
    unsafe {
        (*res).free = free;
        // kref_init(&res->refcount), see include/linux/kref.h.
        bindings::refcount_set(&raw mut (*res).refcount.refcount, 1);
    }

    let mut ret: c_int = 0;
    if let Some(init) = init {
        // SAFETY: `init` receives `res` and `data` and returns the
        // status, exactly like the C call site; on failure the resource
        // is left initialized but not listed, like C.
        ret = unsafe { init(res, data) };
        if ret != 0 {
            return ret;
        }
    } else {
        // SAFETY: `res` is caller-owned; setting `data` directly
        // mirrors the C `res->data = data`.
        unsafe { (*res).data = data };
    }

    // The helper binding takes usize for the flags (-fno-builtin maps
    // unsigned long to usize); c_ulong is the same width but a distinct
    // type.
    let mut flags: usize = 0;
    // SAFETY: `test` is the live test context; the lock and the list
    // insertion mirror the C body.  The list reference is established by
    // the kref_init() above.
    unsafe {
        bindings::spin_lock_irqsave(&raw mut (*test).lock, &mut flags);
        bindings::list_add_tail(&raw mut (*res).node, &raw mut (*test).resources);
        bindings::spin_unlock_irqrestore(&raw mut (*test).lock, flags);
    }

    ret
}

/// `kunit_remove_resource()` of `lib/kunit/resource.c`, C ABI entry
/// point, see `include/kunit/resource.h`.
///
/// # Safety
///
/// `test` and `res` obey the same contract as the C function.
#[unsafe(export_name = "kunit_remove_resource_rs")]
pub unsafe extern "C" fn kunit_remove_resource(
    test: *mut bindings::kunit,
    res: *mut bindings::kunit_resource,
) {
    let mut flags: usize = 0;
    let was_linked: bool;
    // SAFETY: the lock and the list operations mirror the C body; the
    // resource stays valid because the caller holds a reference to it.
    unsafe {
        bindings::spin_lock_irqsave(&raw mut (*test).lock, &mut flags);
        was_linked = bindings::list_empty(&raw const (*res).node) == 0;
        bindings::list_del_init(&raw mut (*res).node);
        bindings::spin_unlock_irqrestore(&raw mut (*test).lock, flags);
    }

    // Only a listed resource held a reference, so drop it only for those.
    if was_linked {
        // SAFETY: `res` is the caller's live resource.
        unsafe { bindings::kunit_put_resource(res) };
    }
}

/// `kunit_destroy_resource()` of `lib/kunit/resource.c`, C ABI entry
/// point, see `include/kunit/resource.h`.
///
/// # Safety
///
/// `test`, `match` and `match_data` obey the same contract as the
/// C function.
#[unsafe(export_name = "kunit_destroy_resource_rs")]
pub unsafe extern "C" fn kunit_destroy_resource(
    test: *mut bindings::kunit,
    match_: bindings::kunit_resource_match_t,
    match_data: *mut c_void,
) -> c_int {
    // SAFETY: `kunit_find_resource()` is the C helper wrapping the
    // kunit_find_resource() static inline, which takes a reference to the
    // found resource under the test lock.
    let res = unsafe { bindings::kunit_find_resource(test, match_, match_data) };
    if res.is_null() {
        return ENOENT.to_errno();
    }

    // SAFETY: `res` is the found resource; removing it drops the list
    // reference, then the explicit put drops the find() reference, like C.
    unsafe {
        kunit_remove_resource(test, res);
        bindings::kunit_put_resource(res);
    }

    0
}

/// `kunit_add_action()` of `lib/kunit/resource.c`, C ABI entry point,
/// see `include/kunit/resource.h`.
///
/// # Safety
///
/// `test`, `action` and `ctx` obey the same contract as the C
/// function.
#[unsafe(export_name = "kunit_add_action_rs")]
pub unsafe extern "C" fn kunit_add_action(
    test: *mut bindings::kunit,
    action: bindings::kunit_action_t,
    ctx: *mut c_void,
) -> c_int {
    // `_KUNIT_SAVE_LOC()` from include/kunit/test.h runs on every
    // KUNIT_ASSERT_NOT_NULL_MSG() call, not only on failure; WRITE_ONCE()
    // is mirrored by volatile stores so the try-catch "last line seen"
    // diagnostic reports the same location in both states.
    // SAFETY: `test` is the live test context of the entry point
    // contract.
    unsafe {
        core::ptr::write_volatile(
            &raw mut (*test).last_seen.file,
            kernel::str::as_char_ptr_in_const_context(FILE),
        );
        core::ptr::write_volatile(&raw mut (*test).last_seen.line, NULL_ACTION_LINE);
    }

    if action.is_none() {
        // SAFETY: `test` is the current test context; this aborts the
        // test case like the C `KUNIT_ASSERT_NOT_NULL_MSG()`.
        unsafe { fail_null_action(test) };
    }

    // C: kzalloc_obj(*action_ctx), a zeroed allocation.
    let mut action_ctx = match KBox::<KUnitActionCtx>::new_uninit(GFP_KERNEL) {
        Ok(action_ctx) => action_ctx,
        Err(_) => return ENOMEM.to_errno(),
    };
    // SAFETY: the allocation is fresh and exclusive; zeroing it and then
    // filling the fields reproduces `kzalloc_obj()` plus the three C
    // assignments in the same order.
    let action_ctx = unsafe {
        action_ctx.as_mut_ptr().write_bytes(0, 1);
        action_ctx.write(KUnitActionCtx {
            res: bindings::kunit_resource::default(),
            func: action,
            ctx,
        })
    };
    let action_ctx = KBox::into_raw(action_ctx);

    // SAFETY: `action_ctx` is the fresh allocation above; KUnit owns
    // the resource from here on and frees it through `should_kfree`.
    unsafe {
        (*action_ctx).res.should_kfree = true;
        // The init callback is NULL, so this cannot fail, like C.
        kunit_add_resource(
            test,
            None,
            Some(action_free),
            &raw mut (*action_ctx).res,
            action_ctx.cast(),
        );
    }

    0
}

/// `kunit_add_action_or_reset()` of `lib/kunit/resource.c`, C ABI
/// entry point, see `include/kunit/resource.h`.
///
/// # Safety
///
/// `test`, `action` and `ctx` obey the same contract as the C
/// function.
#[unsafe(export_name = "kunit_add_action_or_reset_rs")]
pub unsafe extern "C" fn kunit_add_action_or_reset(
    test: *mut bindings::kunit,
    action: bindings::kunit_action_t,
    ctx: *mut c_void,
) -> c_int {
    // SAFETY: forwards the caller's contract.
    let ret = unsafe { kunit_add_action(test, action, ctx) };
    if ret != 0 {
        // A NULL action aborts the test inside `kunit_add_action()`
        // before this path, so `action` is always `Some` on failure;
        // C calls action(ctx) unconditionally.
        if let Some(action) = action {
            // SAFETY: the caller's contract; C calls action(ctx) when the
            // action could not be deferred.
            unsafe { action(ctx) };
        }
    }
    ret
}

/// `__kunit_action_match()` of `lib/kunit/resource.c`: match only
/// resources installed by `kunit_add_action()` whose function and
/// context equal the searched pair.
unsafe extern "C" fn action_match(
    _test: *mut bindings::kunit,
    res: *mut bindings::kunit_resource,
    match_data: *mut c_void,
) -> bool {
    // SAFETY: `res` is a resource on the test's list; `match_data`
    // points at the KUnitActionCtx the caller filled with the pair.
    let match_ctx = unsafe { &*(match_data.cast::<KUnitActionCtx>()) };
    // SAFETY: `res` is the embedded resource of a KUnitActionCtx (the
    // container_of() premise of the C function).
    let res_ctx = unsafe { container_of!(res, KUnitActionCtx, res) };

    // Only resources freed by action_free are actions; fn_addr_eq()
    // compares the code pointers the way C's `!=` on function addresses
    // does.
    // SAFETY: `res` is a live entry; `free` is stable under the test
    // lock held by kunit_find_resource().
    let free_fn = action_free as unsafe extern "C" fn(*mut bindings::kunit_resource);
    let is_action = match unsafe { (*res).free } {
        Some(free) => core::ptr::fn_addr_eq(free, free_fn),
        None => false,
    };
    if !is_action {
        return false;
    }

    // SAFETY: both entries are live; C requires the function and context
    // pair to match.  fn_addr_eq() compares code pointers the way C's
    // `==` does; a NULL function matches NULL like C.
    unsafe {
        let res_func = (*res_ctx).func;
        match (res_func, match_ctx.func) {
            (Some(a), Some(b)) => core::ptr::fn_addr_eq(a, b) && (*res_ctx).ctx == match_ctx.ctx,
            (None, None) => (*res_ctx).ctx == match_ctx.ctx,
            _ => false,
        }
    }
}

/// `kunit_remove_action()` of `lib/kunit/resource.c`, C ABI entry
/// point, see `include/kunit/resource.h`.
///
/// # Safety
///
/// `test`, `action` and `ctx` obey the same contract as the C
/// function.
#[unsafe(export_name = "kunit_remove_action_rs")]
pub unsafe extern "C" fn kunit_remove_action(
    test: *mut bindings::kunit,
    action: bindings::kunit_action_t,
    ctx: *mut c_void,
) {
    // The C body leaves the embedded resource uninitialized (it is never
    // read during matching); zeroing it is the safe spelling of the same
    // dead store.
    // SAFETY: zeroed() on the MaybeZeroable bindgen struct is the C
    // uninitialized stack slot, never read before the pair is set.
    let mut match_ctx = KUnitActionCtx {
        res: unsafe { core::mem::zeroed() },
        func: action,
        ctx,
    };

    // SAFETY: find_resource() takes a reference to the matching resource
    // under the test lock.
    let res = unsafe {
        bindings::kunit_find_resource(test, Some(action_match), &raw mut match_ctx as *mut c_void)
    };
    if !res.is_null() {
        // SAFETY: `res` is the found action resource; clearing the free
        // callback prevents the action from running, then remove and put
        // mirror the C body.
        unsafe {
            (*res).free = None;
            kunit_remove_resource(test, res);
            bindings::kunit_put_resource(res);
        }
    }
}

/// `kunit_release_action()` of `lib/kunit/resource.c`, C ABI entry
/// point, see `include/kunit/resource.h`.
///
/// # Safety
///
/// `test`, `action` and `ctx` obey the same contract as the C
/// function.
#[unsafe(export_name = "kunit_release_action_rs")]
pub unsafe extern "C" fn kunit_release_action(
    test: *mut bindings::kunit,
    action: bindings::kunit_action_t,
    ctx: *mut c_void,
) {
    // The C body leaves the embedded resource uninitialized (it is never
    // read during matching); zeroing it is the safe spelling of the same
    // dead store.
    // SAFETY: zeroed() on the MaybeZeroable bindgen struct is the C
    // uninitialized stack slot, never read before the pair is set.
    let mut match_ctx = KUnitActionCtx {
        res: unsafe { core::mem::zeroed() },
        func: action,
        ctx,
    };

    // SAFETY: find_resource() takes a reference to the matching resource
    // under the test lock.
    let res = unsafe {
        bindings::kunit_find_resource(test, Some(action_match), &raw mut match_ctx as *mut c_void)
    };
    if !res.is_null() {
        // SAFETY: removing the listed resource runs action_free() through
        // the put, which executes the action exactly once, like C.
        unsafe {
            kunit_remove_resource(test, res);
            bindings::kunit_put_resource(res);
        }
    }
}
