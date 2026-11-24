// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the KUnit-managed device helpers, the C ABI
//! facade for `lib/kunit/device.c`.
//!
//! `lib/kunit/device.c` cannot call the Rust API directly: it goes through
//! these `extern "C"` symbols, and it keeps doing so, because the C file
//! carries the `EXPORT_SYMBOL_GPL()`s and the `kunit_bus_init()` /
//! `kunit_bus_shutdown()` module lifecycle hooks that `lib/kunit/test.c`
//! calls unchanged.  With `CONFIG_RUST=n` the original C implementation in
//! `lib/kunit/device.c` is used instead, so a kernel without Rust support
//! still links.
//!
//! The six entry points mirror `kunit_bus_init()` (lib/kunit/device.c:44),
//! `kunit_bus_shutdown()` (lib/kunit/device.c:58),
//! `kunit_driver_create()` (lib/kunit/device.c:74),
//! `kunit_device_register_with_driver()` (lib/kunit/device.c:131),
//! `kunit_device_register()` (lib/kunit/device.c:156) and
//! `kunit_device_unregister()` (lib/kunit/device.c:189) of the baseline
//! commit.  The `device`, `device_driver`, `bus_type` and `kunit`
//! layouts come from bindgen (`include/linux/device.h` through the
//! driver-core headers of `bindings_helper.h`, and
//! `include/kunit/test.h`): the device-model core and the KUnit core own
//! that memory, so the two sides cannot disagree on layout.
//!
//! `kunit_kzalloc()` is a static inline over `kunit_kmalloc_array()` plus
//! `__GFP_ZERO`, so the Rust half spells the same call through the
//! bindgen-visible core function.
//!
//! `CONFIG_KUNIT` is tristate, so the `kunit.ko` module (or the built-in
//! KUnit core) references these `_rs` symbols from `kernel.o`.  Unlike
//! the built-in-only lib units the `_rs` names therefore stay out of the
//! `rust_exports` denylist in `rust/Makefile` and keep the automatic
//! `EXPORT_SYMBOL_RUST_GPL` export, the same deliberate tristate
//! exception `polynomial_calc_rs` uses.
//!
//! `THIS_MODULE` cannot be spelled in `kernel.o`: it is `NULL` for
//! built-in code, and for `kunit.ko` it is the per-module
//! `__this_module` that only the module loader knows about.
//! `kunit_bus_init_rs()`, `kunit_driver_create_rs()` and
//! `kunit_device_register_rs()` therefore take the owner as a
//! `*mut module` parameter and the C shell passes its own
//! `THIS_MODULE`, so the value is identical to the C body in both states.
//!
//! # Divergence from C
//!
//! None.  Allocation order, error paths and the `kunit_add_action()`
//! registration order all match the C body bit for bit.

use crate::ffi::{c_char, c_int, c_long, c_void};
use core::mem::size_of;
use core::ptr;

use crate::alloc::KBox;
use crate::alloc::flags::GFP_KERNEL;
use crate::bindings;
use crate::container_of;
use crate::error::code::ENOMEM;

/// The root device for the KUnit bus, parent of all `kunit_device`s
/// (lib/kunit/device.c `kunit_bus_device`).
struct KunitBusDevice(*mut bindings::device);

// SAFETY: `KunitBusDevice` is module-private; its inner pointer is
// written only by `kunit_bus_init_rs()` /
// `kunit_bus_shutdown_rs()` (module init/exit, serialized by the driver
// core) and is only ever read (never dereferenced as a reference) by this
// file, exactly when the C original touches its file-scope
// `kunit_bus_device`.
unsafe impl Sync for KunitBusDevice {}

static mut KUNIT_BUS_DEVICE: KunitBusDevice = KunitBusDevice(ptr::null_mut());

/// The `kunit` bus type (lib/kunit/device.c `kunit_bus_type`).
struct KunitBusType(bindings::bus_type);

// SAFETY: `KUNIT_BUS_TYPE` is initialized once at compile time with the
// designated-initializer equivalent of the C `kunit_bus_type` and is only
// ever read afterwards: `bus_register()` and `bus_unregister()` take
// `*const bus_type` and the driver core keeps its own copies.
unsafe impl Sync for KunitBusType {}

static KUNIT_BUS_TYPE: KunitBusType = KunitBusType({
    // SAFETY: `zeroed()` on a bindgen C struct is the C designated-
    // initializer equivalent `kunit_bus_type = { .name = "kunit" }`:
    // only `name` is set, every other field stays zero like C.
    let mut bus: bindings::bus_type = unsafe { core::mem::zeroed() };
    bus.name = c"kunit".as_ptr().cast();
    bus
});

/// A device owned by a KUnit test (lib/kunit/device.c `struct kunit_device`).
#[repr(C)]
struct KunitDevice {
    dev: bindings::device,
    /// The KUnit test which owns this device, set by
    /// `kunit_device_register_internal()` and read by neither language,
    /// exactly like C's write-only `owner` field.  The underscore keeps
    /// `-D warnings` quiet about the deliberate dead store.
    _owner: *mut bindings::kunit,
    /// The driver managed by KUnit and unique to this device, if any.
    driver: *const bindings::device_driver,
}

/// `KUNIT_DEFINE_ACTION_WRAPPER(device_unregister_wrapper,
/// device_unregister, struct device *)` (lib/kunit/device.c:20): the
/// deferred-action wrapper KUnit runs when a test ends.
unsafe extern "C" fn device_unregister_wrapper(object: *mut c_void) {
    // SAFETY: `object` is the `&kunit_dev->dev` context registered by
    // `kunit_device_register_internal()`, and KUnit hands it back unchanged.
    unsafe { bindings::device_unregister(object.cast()) }
}

/// `KUNIT_DEFINE_ACTION_WRAPPER(driver_unregister_wrapper,
/// driver_unregister, struct device_driver *)` (lib/kunit/device.c:21): the
/// deferred-action wrapper KUnit runs when a test ends.
unsafe extern "C" fn driver_unregister_wrapper(object: *mut c_void) {
    // SAFETY: `object` is the driver registered by `kunit_driver_create()`,
    // and KUnit hands it back unchanged.
    unsafe { bindings::driver_unregister(object.cast()) }
}

/// `kunit_device_release()` (lib/kunit/device.c:66-69): release a fake
/// KUnit device by freeing its `struct kunit_device`.
unsafe extern "C" fn kunit_device_release(d: *mut bindings::device) {
    // SAFETY: `d` points at the `dev` member of a `KunitDevice` the
    // device model no longer references (the `release` contract).  Freeing
    // it through the same `Kmalloc` allocator it was allocated with matches
    // C's `kfree(to_kunit_device(d))`.
    let kd = unsafe { container_of!(d, KunitDevice, dev) };
    unsafe {
        drop(KBox::from_raw(kd));
    }
}

/// `kunit_bus_init()` (lib/kunit/device.c:44-56): register the 'kunit'
/// root device and the 'kunit' bus.
///
/// `owner` is the caller's `THIS_MODULE` (see the module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_bus_init_rs(owner: *mut bindings::module) -> c_int {
    // SAFETY: the name is a NUL-terminated static string and `owner` is the
    // kunit module or `NULL` when built in, the two values C's
    // `root_device_register()` passes to `__root_device_register()`.
    unsafe {
        KUNIT_BUS_DEVICE = KunitBusDevice(bindings::__root_device_register(
            c"kunit".as_ptr().cast::<c_char>(),
            owner,
        ));
    }
    let dev = unsafe { KUNIT_BUS_DEVICE.0 };
    // SAFETY: `dev` is either a valid device pointer or an error pointer,
    // the two cases `IS_ERR()` distinguishes.  The failed pointer stays in
    // `KUNIT_BUS_DEVICE` exactly like the C body leaves it.
    if unsafe { bindings::IS_ERR(dev.cast()) } {
        // SAFETY: `PTR_ERR()` only reads the error pointer value.
        return unsafe { bindings::PTR_ERR(dev.cast()) } as c_int;
    }
    // SAFETY: `KUNIT_BUS_TYPE` is a static `bus_type` whose `name`
    // points at a NUL-terminated static string; `bus_register()` copies
    // what it needs and the type stays alive for the whole kernel lifetime.
    let error = unsafe { bindings::bus_register(&raw const KUNIT_BUS_TYPE.0) };
    if error != 0 {
        // SAFETY: `dev` is the device just registered above; C does the
        // same cleanup on this error path.
        unsafe { bindings::root_device_unregister(dev) };
    }
    error
}

/// `kunit_bus_shutdown()` (lib/kunit/device.c:58-64): unregister the
/// 'kunit' bus and root device.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_bus_shutdown_rs() {
    // SAFETY: module-private state written only from this file.
    let dev = unsafe { KUNIT_BUS_DEVICE.0 };
    // SAFETY: `IS_ERR()` only reads the pointer value; the check is
    // C's `IS_ERR_OR_NULL()`.
    if dev.is_null() || unsafe { bindings::IS_ERR(dev.cast()) } {
        return;
    }
    // SAFETY: `KUNIT_BUS_TYPE` is the registered bus type; `dev` is the
    // live root device (the guard above proves it is neither `NULL` nor an
    // error pointer).
    unsafe {
        bindings::bus_unregister(&raw const KUNIT_BUS_TYPE.0);
        bindings::root_device_unregister(dev);
    }
    // SAFETY: the static is module-private and the device is unregistered
    // above; clearing it matches C's trailing `kunit_bus_device = NULL`.
    unsafe {
        KUNIT_BUS_DEVICE = KunitBusDevice(ptr::null_mut());
    }
}

/// `kunit_driver_create()` (lib/kunit/device.c:74-93): create and register
/// a KUnit-managed `struct device_driver` on the kunit_bus.
///
/// `owner` is the caller's `THIS_MODULE` (see the module docs).
/// Returns an error pointer on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_driver_create_rs(
    test: *mut bindings::kunit,
    name: *const c_char,
    owner: *mut bindings::module,
) -> *mut bindings::device_driver {
    // SAFETY: `test` is the live test context and the size is the bindgen
    // layout of `struct device_driver`; this is C's
    // `kunit_kzalloc(test, sizeof(*driver), GFP_KERNEL)` spelled through
    // `kunit_kmalloc_array()` plus `__GFP_ZERO`.
    let driver = unsafe {
        bindings::kunit_kmalloc_array(
            test,
            1,
            size_of::<bindings::device_driver>(),
            bindings::GFP_KERNEL | bindings::__GFP_ZERO,
        )
    }
    .cast::<bindings::device_driver>();
    if driver.is_null() {
        return ENOMEM.to_ptr();
    }
    // SAFETY: `driver` points at a fresh zeroed allocation owned here;
    // `name` is the NUL-terminated name the caller supplied.  The
    // `kstrdup_const()` failure (`NULL`) is stored unchecked like C.
    unsafe {
        (*driver).name = bindings::kunit_kstrdup_const(test, name, bindings::GFP_KERNEL);
        (*driver).bus = &raw const KUNIT_BUS_TYPE.0;
        (*driver).owner = owner;
    }
    // SAFETY: `driver` is the initialized registration object.
    let err = unsafe { bindings::driver_register(driver) };
    if err != 0 {
        // SAFETY: `driver` is the test-managed allocation, freed like the C
        // error path.
        unsafe { bindings::kunit_kfree(test, driver.cast()) };
        return unsafe { bindings::ERR_PTR(err as c_long).cast() };
    }
    // SAFETY: `driver` stays alive until the wrapper unregisters it at test
    // exit (the return value is ignored exactly like the C body).
    unsafe {
        bindings::kunit_add_action(test, Some(driver_unregister_wrapper), driver.cast());
    }
    driver
}

/// `kunit_device_register_internal()` (lib/kunit/device.c:95-126): create a
/// kunit_device, attach it to the kunit_bus and return it, or an error
/// pointer.
unsafe fn kunit_device_register_internal(
    test: *mut bindings::kunit,
    name: *const c_char,
) -> *mut KunitDevice {
    // SAFETY: `GFP_KERNEL` matches the C `kzalloc_obj()` flags; the
    // `Kmalloc` allocator is the same slab C's `kfree()` frees from.
    let mut kd = match KBox::<KunitDevice>::new_uninit(GFP_KERNEL) {
        Ok(kd) => kd,
        Err(_) => return ENOMEM.to_ptr(),
    };
    // SAFETY: the allocation is fresh; zeroing it reproduces
    // `kzalloc_obj()`, then the fields the C body sets are filled in the
    // same order.
    let kd = unsafe {
        kd.as_mut_ptr().write_bytes(0, 1);
        kd.write(KunitDevice {
            dev: core::mem::zeroed(),
            _owner: test,
            driver: ptr::null(),
        })
    };
    let kd_ptr = KBox::into_raw(kd);
    // SAFETY: `test` is the live test context and `name` the
    // NUL-terminated device name; the varargs are the two `const char *`
    // arguments of the C `dev_set_name(&dev, "%s.%s", test->name, name)`.
    let err = unsafe {
        bindings::dev_set_name(
            &raw mut (*kd_ptr).dev,
            c"%s.%s".as_ptr().cast::<c_char>(),
            (*test).name,
            name,
        )
    };
    if err != 0 {
        // SAFETY: `kd_ptr` is still fully owned here; freeing it matches
        // C's `kfree(kunit_dev)` error path.
        unsafe {
            drop(KBox::from_raw(kd_ptr));
        }
        // SAFETY: `ERR_PTR()` is a value cast, the C `ERR_PTR(err)`.
        return unsafe { bindings::ERR_PTR(err as c_long).cast() };
    }
    // SAFETY: the fields the C body assigns before `device_register()`.
    unsafe {
        (*kd_ptr).dev.release = Some(kunit_device_release);
        (*kd_ptr).dev.bus = &raw const KUNIT_BUS_TYPE.0;
        (*kd_ptr).dev.parent = KUNIT_BUS_DEVICE.0;
    }
    // SAFETY: `dev` is the initialized registration object.
    let err = unsafe { bindings::device_register(&raw mut (*kd_ptr).dev) };
    if err != 0 {
        // SAFETY: the failed device is dropped like C's `put_device()`
        // path, which ends in `kunit_device_release()`.
        unsafe { bindings::put_device(&raw mut (*kd_ptr).dev) };
        // SAFETY: `ERR_PTR()` is a value cast, the C `ERR_PTR(err)`.
        return unsafe { bindings::ERR_PTR(err as c_long).cast() };
    }
    // SAFETY: the two writes are the C post-registration setup; the mask is
    // `DMA_BIT_MASK(32)`.
    unsafe {
        (*kd_ptr).dev.dma_mask = &raw mut (*kd_ptr).dev.coherent_dma_mask;
        (*kd_ptr).dev.coherent_dma_mask = 0xffff_ffff;
    }
    // SAFETY: `dev` stays alive until the wrapper unregisters it at test
    // exit (the return value is ignored exactly like the C body).
    unsafe {
        bindings::kunit_add_action(
            test,
            Some(device_unregister_wrapper),
            (&raw mut (*kd_ptr).dev).cast(),
        );
    }
    kd_ptr
}

/// `kunit_device_register_with_driver()` (lib/kunit/device.c:131-141):
/// create and register a new KUnit-managed device, using the user-supplied
/// device_driver.  Returns an error pointer on failure.
///
/// `_drv` is ignored by the C body in this kernel version and so it is
/// here, exactly like the baseline.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_device_register_with_driver_rs(
    test: *mut bindings::kunit,
    name: *const c_char,
    _drv: *const bindings::device_driver,
) -> *mut bindings::device {
    // SAFETY: `test` and `name` are forwarded to the internal helper with
    // the same contract as the C body.
    let kd = unsafe { kunit_device_register_internal(test, name) };
    // SAFETY: `IS_ERR()` only reads the pointer value; the check is
    // C's `IS_ERR_OR_NULL()` and the pointer is forwarded as-is.
    if kd.is_null() || unsafe { bindings::IS_ERR(kd.cast()) } {
        return kd.cast();
    }
    // SAFETY: `kd` is a live `KunitDevice` whose `dev` is registered.
    unsafe { &raw mut (*kd).dev }
}

/// `kunit_device_register()` (lib/kunit/device.c:156-176): create and
/// register a new KUnit-managed device, including a matching device_driver.
/// Returns an error pointer on failure.
///
/// `owner` is the caller's `THIS_MODULE` (see the module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_device_register_rs(
    test: *mut bindings::kunit,
    name: *const c_char,
    owner: *mut bindings::module,
) -> *mut bindings::device {
    // SAFETY: forward the caller's test context, name and `THIS_MODULE`,
    // the values C's `kunit_driver_create()` receives.
    let drv = unsafe { kunit_driver_create_rs(test, name, owner) };
    // SAFETY: `drv` is either a valid driver or an error pointer, the two
    // cases `IS_ERR()` distinguishes; `ERR_CAST()` forwards it as-is.
    if unsafe { bindings::IS_ERR(drv.cast()) } {
        return drv.cast();
    }
    // SAFETY: same contract as `kunit_device_register_with_driver_rs()`.
    let kd = unsafe { kunit_device_register_internal(test, name) };
    // SAFETY: `IS_ERR()` only reads the pointer value, the two cases the
    // C `IS_ERR()` distinguishes.
    if unsafe { bindings::IS_ERR(kd.cast()) } {
        // SAFETY: `drv` is the live driver registered above; releasing its
        // action here matches C's error path.
        unsafe {
            bindings::kunit_release_action(test, Some(driver_unregister_wrapper), drv.cast());
        }
        return kd.cast();
    }
    // SAFETY: `kd` is live and `drv` stays owned by the device like the C
    // body's `dev->driver = drv`.
    unsafe { (*kd).driver = drv };
    // SAFETY: `kd` is a live `KunitDevice` whose `dev` is registered.
    unsafe { &raw mut (*kd).dev }
}

/// `kunit_device_unregister()` (lib/kunit/device.c:189-200): unregister a
/// KUnit-managed device early (including the driver, if automatically
/// created).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_device_unregister_rs(
    test: *mut bindings::kunit,
    dev: *mut bindings::device,
) {
    // SAFETY: `dev` points at the `dev` member of a live `KunitDevice`
    // created by this module, the `container_of()` premise of the C body.
    let driver = unsafe { (*container_of!(dev, KunitDevice, dev)).driver };
    // SAFETY: `test` created the device; releasing the wrapper matches C.
    unsafe {
        bindings::kunit_release_action(test, Some(device_unregister_wrapper), dev.cast());
    }
    if !driver.is_null() {
        // SAFETY: `driver->name` was set by `kunit_driver_create()`
        // (possibly `NULL`, which `kunit_kfree_const()` accepts).  The
        // `const` cast mirrors C's `(void *)driver` and
        // `kunit_kfree_const(test, driver_name)`.
        let driver_name = unsafe { (*driver).name };
        unsafe {
            bindings::kunit_release_action(
                test,
                Some(driver_unregister_wrapper),
                driver.cast_mut().cast(),
            );
            bindings::kunit_kfree_const(test, driver_name.cast());
        }
    }
}
