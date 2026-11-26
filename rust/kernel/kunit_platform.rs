// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the KUnit-managed platform device and driver
//! helpers, the C ABI facade for `lib/kunit/platform.c`.
//!
//! `lib/kunit/platform.c` cannot call the Rust API directly: it goes through
//! these `extern "C"` symbols, and it keeps doing so, because the C file
//! carries the `EXPORT_SYMBOL_GPL()`s.  With `CONFIG_RUST=n` the original C
//! implementation in `lib/kunit/platform.c` is used instead, so a kernel
//! without Rust support still links.
//!
//! The six entry points mirror `kunit_platform_device_alloc()`
//! (lib/kunit/platform.c:51), `kunit_platform_device_add()`
//! (lib/kunit/platform.c:94), `kunit_platform_device_register_full()`
//! (lib/kunit/platform.c:145), `kunit_platform_device_unregister()`
//! (lib/kunit/platform.c:180), `kunit_platform_device_prepare_wait_for_probe()`
//! (lib/kunit/platform.c:267) and `kunit_platform_driver_register()`
//! (lib/kunit/platform.c:355) of the baseline commit.  The
//! `platform_device`, `platform_device_info`, `platform_driver`, `device`,
//! `completion`, `notifier_block`, `bus_type` and `kunit` layouts come from
//! bindgen (`include/linux/platform_device.h` and `include/linux/device/bus.h`
//! through `bindings_helper.h`, and `include/kunit/test.h`): the platform
//! bus core and the KUnit core own that memory, so the two sides cannot
//! disagree on layout.
//!
//! `kunit_alloc_resource()`, `kunit_find_resource()`, `kunit_put_resource()`
//! and `kunit_kzalloc()` are static inlines in `include/kunit/resource.h` and
//! `include/kunit/test.h`, so the Rust half reaches them through the C
//! helpers in `rust/helpers/kunit.c`.  `device_lock()` and
//! `device_unlock()` are static inlines in `include/linux/device.h`, so they
//! get the same treatment through `rust/helpers/device.c`.
//!
//! `CONFIG_KUNIT` is tristate, so the `kunit.ko` module (or the built-in
//! KUnit core) references these `_rs` symbols from `kernel.o`.  The `_rs`
//! names therefore stay out of the `rust_exports` denylist in
//! `rust/Makefile` and keep the automatic `EXPORT_SYMBOL_RUST_GPL` export,
//! the same deliberate tristate exception the kunit-device and kunit-fwnode
//! facades use.
//!
//! `THIS_MODULE` and `KBUILD_MODNAME` cannot be spelled in `kernel.o`:
//! `THIS_MODULE` is `NULL` for built-in code and the per-module
//! `__this_module` for `kunit.ko`, while `KBUILD_MODNAME` is the name of
//! the compound module the C file ends up in (`kunit`).  The C shell passes
//! both through to `kunit_platform_driver_register_rs()`, so the values are
//! identical to the C body in both states.
//!
//! # Divergence from C
//!
//! None.  Call order, error paths, the resource redirect and the
//! `kunit_add_action_or_reset()` registration all match the C body bit for
//! bit.

use crate::bindings;
use crate::container_of;
use crate::error::code::ENOMEM;
use crate::ffi::{c_char, c_int, c_long, c_ulong, c_void};
use core::mem::{offset_of, size_of};
use core::ptr::addr_of_mut;

/// `struct kunit_platform_device_alloc_params` of `lib/kunit/platform.c`,
/// mirrored field for field.  The struct is private to that file, so bindgen
/// cannot see it; the layout matters because the Rust half hands the
/// pointer to its own `alloc_init` callback and reads the fields back.
#[repr(C)]
struct KUnitPlatformDeviceAllocParams {
    name: *const c_char,
    id: c_int,
}

// Pin the mirror against the C layout: struct
// kunit_platform_device_alloc_params in lib/kunit/platform.c is
// { const char *name; int id; }.
const _: () = {
    assert!(offset_of!(KUnitPlatformDeviceAllocParams, name) == 0);
    assert!(offset_of!(KUnitPlatformDeviceAllocParams, id) == size_of::<*const c_char>());
};

/// `struct kunit_platform_device_probe_nb` of `lib/kunit/platform.c`,
/// mirrored field for field.  The struct is private to that file, so bindgen
/// cannot see it; the layout matters because the Rust half hands the address
/// of the embedded `notifier_block` to the platform bus notifier chain and
/// recovers the struct through `container_of!()`.
#[repr(C)]
struct KUnitPlatformDeviceProbeNb {
    x: *mut bindings::completion,
    dev: *mut bindings::device,
    nb: bindings::notifier_block,
}

// Pin the mirror against the C layout: struct
// kunit_platform_device_probe_nb in lib/kunit/platform.c is
// { struct completion *x; struct device *dev; struct notifier_block nb; },
// with the notifier block at offset two pointers in (the container_of()
// premise of kunit_platform_device_probe_notify()).
const _: () = {
    assert!(offset_of!(KUnitPlatformDeviceProbeNb, x) == 0);
    assert!(offset_of!(KUnitPlatformDeviceProbeNb, dev) == size_of::<*mut bindings::completion>());
    assert!(
        offset_of!(KUnitPlatformDeviceProbeNb, nb)
            == size_of::<*mut bindings::completion>() + size_of::<*mut bindings::device>()
    );
};

/// `KUNIT_DEFINE_ACTION_WRAPPER(platform_device_unregister_wrapper,
/// platform_device_unregister, struct platform_device *)`
/// (lib/kunit/platform.c:82): the deferred-action wrapper KUnit runs when a
/// test ends.
unsafe extern "C" fn platform_device_unregister_wrapper(object: *mut c_void) {
    // SAFETY: `object` is the `struct platform_device *` registered by
    // `kunit_platform_device_add()` or `kunit_platform_device_register_full()`,
    // and KUnit hands it back unchanged.
    unsafe { bindings::platform_device_unregister(object.cast()) }
}

/// `KUNIT_DEFINE_ACTION_WRAPPER(platform_driver_unregister_wrapper,
/// platform_driver_unregister, struct platform_driver *)`
/// (lib/kunit/platform.c:299): the deferred-action wrapper KUnit runs when a
/// test ends.
unsafe extern "C" fn platform_driver_unregister_wrapper(object: *mut c_void) {
    // SAFETY: `object` is the `struct platform_driver *` registered by
    // `kunit_platform_driver_register()`, and KUnit hands it back unchanged.
    unsafe { bindings::platform_driver_unregister(object.cast()) }
}

/// `kunit_platform_device_alloc_init()` (lib/kunit/platform.c:20-31): the
/// resource init callback that allocates the platform device and stores it
/// in the resource.
unsafe extern "C" fn alloc_init(res: *mut bindings::kunit_resource, context: *mut c_void) -> c_int {
    // SAFETY: `context` is the `&params` stack value
    // `kunit_platform_device_alloc()` registered; `kunit_alloc_resource()`
    // runs the init callback synchronously while the value is live.
    let params = context.cast::<KUnitPlatformDeviceAllocParams>();
    // SAFETY: `params` follows the `platform_device_alloc()` contract:
    // the bus core copies the name and the id is passed through.
    let pdev = unsafe { bindings::platform_device_alloc((*params).name, (*params).id) };
    if pdev.is_null() {
        return ENOMEM.to_errno();
    }
    // SAFETY: `res` is the resource being initialized; storing the device
    // pointer matches the C body's `res->data = pdev`.
    unsafe { (*res).data = pdev.cast() };
    0
}

/// `kunit_platform_device_alloc_exit()` (lib/kunit/platform.c:34-38): the
/// resource free callback that drops the platform device reference.
unsafe extern "C" fn alloc_exit(res: *mut bindings::kunit_resource) {
    // SAFETY: `res->data` is the platform device stored by `alloc_init()`.
    unsafe { bindings::platform_device_put((*res).data.cast()) }
}

/// `kunit_platform_device_add_exit()` (lib/kunit/platform.c:66-70): the
/// resource free callback installed by `kunit_platform_device_add()` when
/// the device was allocated with `kunit_platform_device_alloc()`.
unsafe extern "C" fn add_exit(res: *mut bindings::kunit_resource) {
    // SAFETY: `res->data` is the platform device registered by
    // `kunit_platform_device_add()`.
    unsafe { bindings::platform_device_unregister((*res).data.cast()) }
}

/// `kunit_platform_device_alloc_match()`
/// (lib/kunit/platform.c:73-80): the resource match callback that locates
/// the allocation resource of a device.
unsafe extern "C" fn alloc_match(
    _test: *mut bindings::kunit,
    res: *mut bindings::kunit_resource,
    match_data: *mut c_void,
) -> bool {
    // SAFETY: `res` is a live resource handed over by the resource list
    // iteration of `kunit_find_resource()`.  `fn_addr_eq()` compares the
    // code pointers the way the C `!=` on function addresses does (the
    // rust/kernel/kunit/static_stub.rs precedent), because a plain `==`
    // on function pointers trips the unpredictable-function-pointer-
    // comparisons lint that the real build denies.
    let free_fn = alloc_exit as unsafe extern "C" fn(*mut bindings::kunit_resource);
    let is_alloc_resource = match unsafe { (*res).free } {
        Some(free) => core::ptr::fn_addr_eq(free, free_fn),
        None => false,
    };
    (unsafe { (*res).data }) == match_data && is_alloc_resource
}

/// `kunit_platform_device_add_match()`
/// (lib/kunit/platform.c:164-170): the resource match callback that locates
/// the added device resource of `kunit_platform_device_unregister()`.
unsafe extern "C" fn add_match(
    _test: *mut bindings::kunit,
    res: *mut bindings::kunit_resource,
    match_data: *mut c_void,
) -> bool {
    // SAFETY: `res` is a live resource handed over by the resource list
    // iteration of `kunit_find_resource()`.  `fn_addr_eq()` compares the
    // code pointers the way the C `!=` on function addresses does.
    let free_fn = add_exit as unsafe extern "C" fn(*mut bindings::kunit_resource);
    let is_add_resource = match unsafe { (*res).free } {
        Some(free) => core::ptr::fn_addr_eq(free, free_fn),
        None => false,
    };
    (unsafe { (*res).data }) == match_data && is_add_resource
}

/// `kunit_platform_device_probe_notify()`
/// (lib/kunit/platform.c:203-215): the bus notifier callback that completes
/// `x` once the device bound its driver.
unsafe extern "C" fn probe_notify(
    nb: *mut bindings::notifier_block,
    event: c_ulong,
    data: *mut c_void,
) -> c_int {
    let dev = data.cast::<bindings::device>();
    // SAFETY: `nb` is the embedded `notifier_block` of a live
    // `KUnitPlatformDeviceProbeNb` registered on the platform bus chain
    // (the `container_of!()` premise is the layout pin above).
    let knb = unsafe { container_of!(nb, KUnitPlatformDeviceProbeNb, nb) };
    // SAFETY: `knb` and `dev` are the stored device and the notified
    // device, read-only here.
    if event != bindings::bus_notifier_event_BUS_NOTIFY_BOUND_DRIVER as c_ulong
        || unsafe { (*knb).dev } != dev
    {
        return bindings::NOTIFY_DONE as c_int;
    }
    // SAFETY: `(*knb).x` is the caller's completion, completed exactly
    // once by this callback like the C body.
    unsafe { bindings::complete((*knb).x) };
    bindings::NOTIFY_OK as c_int
}

/// `kunit_platform_device_probe_nb_remove()`
/// (lib/kunit/platform.c:218-221): the deferred action that removes the bus
/// notifier when the test ends.
unsafe extern "C" fn probe_nb_remove(nb: *mut c_void) -> c_int {
    // SAFETY: `nb` is the embedded `notifier_block` address registered by
    // `kunit_platform_device_prepare_wait_for_probe()`.  The
    // bus_unregister_notifier() prototype returns int
    // (include/linux/device/bus.h:258), so the value is passed through bit
    // for bit and dropped by `probe_nb_remove_action()` below, exactly
    // like the C body's void wrapper discards it.
    unsafe { bindings::bus_unregister_notifier(&raw const bindings::platform_bus_type, nb.cast()) }
}

/// The `kunit_action_t` bridge for `probe_nb_remove()`: the
/// deferred-action callback type returns void (the C wrapper's signature),
/// so the c_int lands in the return register and is ignored, the same
/// discard the C body performs on the bus_unregister_notifier() result.
unsafe extern "C" fn probe_nb_remove_action(nb: *mut c_void) {
    // SAFETY: `nb` is the embedded `notifier_block` address registered by
    // `kunit_platform_device_prepare_wait_for_probe()`.
    let _ = unsafe { probe_nb_remove(nb) };
}

/// `kunit_platform_device_alloc()` (lib/kunit/platform.c:51-62): allocate
/// a test-managed platform device, or `NULL` on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_platform_device_alloc_rs(
    test: *mut bindings::kunit,
    name: *const c_char,
    id: c_int,
) -> *mut bindings::platform_device {
    let params = KUnitPlatformDeviceAllocParams { name, id };
    // SAFETY: `test` is the live test context; `kunit_alloc_resource()`
    // runs `alloc_init` synchronously on the stack `params`, which copies
    // `name` and `id` into the device before returning.
    unsafe {
        bindings::kunit_alloc_resource(
            test,
            Some(alloc_init),
            Some(alloc_exit),
            bindings::GFP_KERNEL,
            core::ptr::addr_of!(params).cast_mut().cast(),
        )
    }
    .cast()
}

/// `kunit_platform_device_add()` (lib/kunit/platform.c:94-132): register
/// a test-managed platform device on the platform bus.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_platform_device_add_rs(
    test: *mut bindings::kunit,
    pdev: *mut bindings::platform_device,
) -> c_int {
    // SAFETY: `pdev` is the caller's platform device;
    // `platform_device_add()` registers it on the platform bus.
    let ret = unsafe { bindings::platform_device_add(pdev) };
    if ret != 0 {
        return ret;
    }
    // SAFETY: `test` is the live test context and `pdev` the just-added
    // device; `kunit_find_resource()` only inspects the resource list.
    let res = unsafe { bindings::kunit_find_resource(test, Some(alloc_match), pdev.cast()) };
    if !res.is_null() {
        // SAFETY: `res` is the allocation resource found above; redirecting
        // its free callback to `add_exit` before putting it is the C
        // refcount transfer explained in the lib/kunit/platform.c comment.
        unsafe {
            (*res).free = Some(add_exit);
            bindings::kunit_put_resource(res);
        }
    } else {
        // SAFETY: `pdev` was added above; on registration failure
        // `kunit_add_action_or_reset()` already ran the wrapper, exactly
        // like the C body's reset semantics.
        let ret = unsafe {
            bindings::kunit_add_action_or_reset(
                test,
                Some(platform_device_unregister_wrapper),
                pdev.cast(),
            )
        };
        if ret != 0 {
            return ret;
        }
    }
    0
}

/// `kunit_platform_device_register_full()`
/// (lib/kunit/platform.c:145-162): register a test-managed platform device
/// described by platform device info, or an error pointer on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_platform_device_register_full_rs(
    test: *mut bindings::kunit,
    pdevinfo: *const bindings::platform_device_info,
) -> *mut bindings::platform_device {
    // SAFETY: `pdevinfo` follows the `platform_device_register_full()`
    // contract; the returned pointer is either a live device or an error
    // pointer, the two cases `IS_ERR()` distinguishes.
    let pdev = unsafe { bindings::platform_device_register_full(pdevinfo) };
    // SAFETY: `IS_ERR()` only reads the pointer value.
    if unsafe { bindings::IS_ERR(pdev.cast()) } {
        return pdev;
    }
    // SAFETY: `test` is the live test context; on failure
    // `kunit_add_action_or_reset()` already ran the wrapper on `pdev`,
    // exactly like the C body's reset semantics.
    let ret = unsafe {
        bindings::kunit_add_action_or_reset(
            test,
            Some(platform_device_unregister_wrapper),
            pdev.cast(),
        )
    };
    if ret != 0 {
        // SAFETY: `ERR_PTR()` is a value cast, the C `ERR_PTR(ret)`.
        return unsafe { bindings::ERR_PTR(ret as c_long).cast() };
    }
    pdev
}

/// `kunit_platform_device_unregister()`
/// (lib/kunit/platform.c:180-195): unregister a test-managed platform device
/// and cancel its release action.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_platform_device_unregister_rs(
    test: *mut bindings::kunit,
    pdev: *mut bindings::platform_device,
) {
    // SAFETY: `test` is the live test context and `pdev` the device the
    // caller registered through this module; the C body looks the resource
    // up with the add_match callback (free == add_exit), so an added
    // allocation resource is found while a wrapper-managed device is not.
    let res = unsafe { bindings::kunit_find_resource(test, Some(add_match), pdev.cast()) };
    if !res.is_null() {
        // SAFETY: `res` is the allocation resource of `pdev`; clearing its
        // free callback before putting it matches the C body's redirect
        // comment.
        unsafe {
            (*res).free = None;
            bindings::kunit_put_resource(res);
        }
    } else {
        // SAFETY: `pdev` was registered through `kunit_platform_device_add()`
        // or `register_full()`; cancelling the deferred action matches the
        // C body.
        unsafe {
            bindings::kunit_remove_action(
                test,
                Some(platform_device_unregister_wrapper),
                pdev.cast(),
            )
        };
    }
    // SAFETY: `pdev` is unregistered exactly once, the C
    // `platform_device_unregister(pdev)`.
    unsafe { bindings::platform_device_unregister(pdev) };
}

/// `kunit_platform_device_prepare_wait_for_probe()`
/// (lib/kunit/platform.c:267-297): prepare a completion to wait for a
/// platform device to probe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_platform_device_prepare_wait_for_probe_rs(
    test: *mut bindings::kunit,
    pdev: *mut bindings::platform_device,
    x: *mut bindings::completion,
) -> c_int {
    // SAFETY: `pdev` is a live platform device; `dev` is its embedded
    // `struct device` like the C `&pdev->dev`.
    let dev = unsafe { addr_of_mut!((*pdev).dev) };
    // SAFETY: `kunit_kzalloc()` allocates and zeroes the notifier block
    // like the C `kunit_kzalloc(test, sizeof(*knb), GFP_KERNEL)`.
    let knb = unsafe {
        bindings::kunit_kzalloc(
            test,
            size_of::<KUnitPlatformDeviceProbeNb>(),
            bindings::GFP_KERNEL,
        )
    }
    .cast::<KUnitPlatformDeviceProbeNb>();
    if knb.is_null() {
        return ENOMEM.to_errno();
    }
    // SAFETY: `knb` is the zeroed allocation above; initializing its
    // fields matches the C body's assignments.
    unsafe {
        (*knb).nb.notifier_call = Some(probe_notify);
        (*knb).dev = dev;
        (*knb).x = x;
    }
    // SAFETY: `dev` is the embedded device of the live `pdev`;
    // `device_lock()` takes the device mutex exactly like the C body.
    unsafe { bindings::device_lock(dev) };
    // SAFETY: `device_is_bound()` only inspects the device state.
    let bound = unsafe { bindings::device_is_bound(dev) };
    if bound {
        // SAFETY: the device is already bound: unlock, complete and free the
        // notifier block, exactly the C body's early-out.
        unsafe {
            bindings::device_unlock(dev);
            bindings::complete(x);
            bindings::kunit_kfree(test, knb.cast());
        }
        return 0;
    }
    // SAFETY: `platform_bus_type` is the platform bus and `knb` the
    // initialized notifier block; the C body ignores the return value of
    // `bus_register_notifier()` the same way.
    unsafe {
        bindings::bus_register_notifier(
            &raw const bindings::platform_bus_type,
            addr_of_mut!((*knb).nb),
        )
    };
    // SAFETY: unlock the device mutex taken above, the C `device_unlock()`.
    unsafe { bindings::device_unlock(dev) };
    // SAFETY: `test` is the live test context; on failure
    // `kunit_add_action_or_reset()` already ran the `probe_nb_remove`
    // action on the embedded notifier block, exactly like the C body's
    // reset semantics.
    unsafe {
        bindings::kunit_add_action_or_reset(
            test,
            Some(probe_nb_remove_action),
            addr_of_mut!((*knb).nb).cast(),
        )
    }
}

/// `kunit_platform_driver_register()`
/// (lib/kunit/platform.c:355-366): register a KUnit test managed platform
/// driver.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_platform_driver_register_rs(
    test: *mut bindings::kunit,
    drv: *mut bindings::platform_driver,
    owner: *mut bindings::module,
    mod_name: *const c_char,
) -> c_int {
    // SAFETY: `drv` is the caller's platform driver, `owner` the C
    // shell's `THIS_MODULE` and `mod_name` its `KBUILD_MODNAME`;
    // `__platform_driver_register()` sets the owner, bus and module name
    // fields exactly like the C `platform_driver_register()` macro.
    let ret = unsafe { bindings::__platform_driver_register(drv, owner, mod_name) };
    if ret != 0 {
        return ret;
    }
    // SAFETY: `test` is the live test context; on failure
    // `kunit_add_action_or_reset()` already ran the wrapper on `drv`,
    // exactly like the C body's reset semantics.
    unsafe {
        bindings::kunit_add_action_or_reset(
            test,
            Some(platform_driver_unregister_wrapper),
            drv.cast(),
        )
    }
}
