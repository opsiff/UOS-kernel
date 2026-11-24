// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the KUnit-managed firmware node helpers, the C
//! ABI facade for `lib/kunit/fwnode.c`.
//!
//! `lib/kunit/fwnode.c` cannot call the Rust API directly: it goes through
//! these `extern "C"` symbols, and it keeps doing so, because the C file
//! carries the `EXPORT_SYMBOL_GPL()`s.  With `CONFIG_RUST=n` the original
//! C implementation in `lib/kunit/fwnode.c` is used instead, so a kernel
//! without Rust support still links.
//!
//! The four entry points mirror
//! `kunit_fwnode_create_software_node()` (lib/kunit/fwnode.c:29),
//! `kunit_software_node_register()` (lib/kunit/fwnode.c:65),
//! `kunit_software_node_register_node_group()` (lib/kunit/fwnode.c:104)
//! and `kunit_device_add_software_node()` (lib/kunit/fwnode.c:135) of the
//! baseline commit.  The `fwnode_handle`, `software_node`,
//! `property_entry`, `device` and `kunit` layouts come from bindgen
//! (`include/linux/property.h` and `include/linux/device.h` through
//! `bindings_helper.h`, and `include/kunit/test.h`); this module only
//! passes pointers through, so the two sides cannot disagree on layout.
//!
//! `CONFIG_KUNIT` is tristate, so the `kunit.ko` module (or the built-in
//! KUnit core) references these `_rs` symbols from `kernel.o`.  The
//! `_rs` names therefore stay out of the `rust_exports` denylist in
//! `rust/Makefile` and keep the automatic `EXPORT_SYMBOL_RUST_GPL`
//! export, the same deliberate tristate exception the kunit-device and
//! kunit-try-catch facades use.
//!
//! # Divergence from C
//!
//! None.  Call order, error paths and the `kunit_add_action_or_reset()`
//! registration (which runs the action immediately on failure) all match the
//! C body bit for bit.

use crate::bindings;
use crate::error::code::ENOENT;
use crate::ffi::{c_int, c_long, c_void};

/// `KUNIT_DEFINE_ACTION_WRAPPER(fwnode_remove_software_node_wrapper,
/// fwnode_remove_software_node, struct fwnode_handle *)`
/// (lib/kunit/fwnode.c:12): the deferred-action wrapper KUnit runs when a
/// test ends.
unsafe extern "C" fn fwnode_remove_software_node_wrapper(object: *mut c_void) {
    // SAFETY: `object` is the `struct fwnode_handle *` registered by
    // `kunit_fwnode_create_software_node()`, and KUnit hands it back
    // unchanged.
    unsafe { bindings::fwnode_remove_software_node(object.cast()) }
}

/// `KUNIT_DEFINE_ACTION_WRAPPER(software_node_unregister_wrapper,
/// software_node_unregister, const struct software_node *)`
/// (lib/kunit/fwnode.c:50): the deferred-action wrapper KUnit runs when a
/// test ends.
unsafe extern "C" fn software_node_unregister_wrapper(object: *mut c_void) {
    // SAFETY: `object` is the `const struct software_node *` registered
    // by `kunit_software_node_register()`, and KUnit hands it back
    // unchanged.
    unsafe { bindings::software_node_unregister(object.cast()) }
}

/// `KUNIT_DEFINE_ACTION_WRAPPER(software_node_unregister_node_group_wrapper,
/// software_node_unregister_node_group,
/// const struct software_node *const *)` (lib/kunit/fwnode.c:89): the
/// deferred-action wrapper KUnit runs when a test ends.
unsafe extern "C" fn software_node_unregister_node_group_wrapper(object: *mut c_void) {
    // SAFETY: `object` is the `const struct software_node *const *`
    // node group registered by
    // `kunit_software_node_register_node_group()`, and KUnit hands it
    // back unchanged.
    unsafe { bindings::software_node_unregister_node_group(object.cast()) }
}

/// `KUNIT_DEFINE_ACTION_WRAPPER(device_remove_software_node_wrapper,
/// device_remove_software_node, struct device *)` (lib/kunit/fwnode.c:118):
/// the deferred-action wrapper KUnit runs when a test ends.
unsafe extern "C" fn device_remove_software_node_wrapper(object: *mut c_void) {
    // SAFETY: `object` is the `struct device *` registered by
    // `kunit_device_add_software_node()`, and KUnit hands it back
    // unchanged.
    unsafe { bindings::device_remove_software_node(object.cast()) }
}

/// `kunit_fwnode_create_software_node()` (lib/kunit/fwnode.c:29-47): create
/// a test-managed software node and return its firmware node handle, or an
/// error pointer on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_fwnode_create_software_node_rs(
    test: *mut bindings::kunit,
    properties: *const bindings::property_entry,
    parent: *const bindings::fwnode_handle,
) -> *mut bindings::fwnode_handle {
    // SAFETY: `properties` and `parent` follow the
    // `fwnode_create_software_node()` contract; the returned pointer is
    // either a live firmware node or an error pointer, the two cases
    // `IS_ERR()` distinguishes.
    let fwnode = unsafe { bindings::fwnode_create_software_node(properties, parent) };
    // SAFETY: `IS_ERR()` only reads the pointer value.
    if unsafe { bindings::IS_ERR(fwnode.cast()) } {
        return fwnode;
    }
    // SAFETY: `test` is the live test context; on failure
    // `kunit_add_action_or_reset()` already ran the wrapper on `fwnode`,
    // exactly like the C body's reset semantics.
    let ret = unsafe {
        bindings::kunit_add_action_or_reset(
            test,
            Some(fwnode_remove_software_node_wrapper),
            fwnode.cast(),
        )
    };
    if ret != 0 {
        // SAFETY: `ERR_PTR()` is a value cast, the C `ERR_PTR(ret)`.
        return unsafe { bindings::ERR_PTR(ret as c_long).cast() };
    }
    fwnode
}

/// `kunit_software_node_register()` (lib/kunit/fwnode.c:65-86): register a
/// test-managed software node and return its firmware node handle, or an
/// error pointer on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_software_node_register_rs(
    test: *mut bindings::kunit,
    node: *const bindings::software_node,
) -> *mut bindings::fwnode_handle {
    // SAFETY: `node` is the software node the caller owns;
    // `software_node_register()` registers it in the driver core.
    let ret = unsafe { bindings::software_node_register(node) };
    if ret != 0 {
        // SAFETY: `ERR_PTR()` is a value cast, the C `ERR_PTR(ret)`.
        return unsafe { bindings::ERR_PTR(ret as c_long).cast() };
    }
    // SAFETY: `node` is the software node registered above.
    let fwnode = unsafe { bindings::software_node_fwnode(node) };
    // SAFETY: `WARN_ON()` only evaluates the condition; this is C's
    // `WARN_ON(!fwnode)`.
    if unsafe { bindings::WARN_ON(fwnode.is_null()) } {
        // SAFETY: `ERR_PTR()` is a value cast; `-ENOENT` matches C.
        return unsafe { bindings::ERR_PTR(ENOENT.to_errno() as c_long).cast() };
    }
    // SAFETY: `test` is the live test context; on failure
    // `kunit_add_action_or_reset()` already ran the wrapper on `node`,
    // exactly like the C body's reset semantics.
    let ret = unsafe {
        bindings::kunit_add_action_or_reset(
            test,
            Some(software_node_unregister_wrapper),
            node.cast_mut().cast(),
        )
    };
    if ret != 0 {
        // SAFETY: `ERR_PTR()` is a value cast, the C `ERR_PTR(ret)`.
        return unsafe { bindings::ERR_PTR(ret as c_long).cast() };
    }
    fwnode
}

/// `kunit_software_node_register_node_group()`
/// (lib/kunit/fwnode.c:104-115): register a test-managed software node group
/// and return 0 on success, a negative error number on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_software_node_register_node_group_rs(
    test: *mut bindings::kunit,
    nodes: *const *const bindings::software_node,
) -> c_int {
    // SAFETY: `nodes` is the node group the caller owns;
    // `software_node_register_node_group()` registers it in the driver
    // core.
    let ret = unsafe { bindings::software_node_register_node_group(nodes) };
    if ret != 0 {
        return ret;
    }
    // SAFETY: `test` is the live test context; on failure
    // `kunit_add_action_or_reset()` already ran the wrapper on `nodes`,
    // exactly like the C body's reset semantics.
    unsafe {
        bindings::kunit_add_action_or_reset(
            test,
            Some(software_node_unregister_node_group_wrapper),
            nodes.cast_mut().cast(),
        )
    }
}

/// `kunit_device_add_software_node()` (lib/kunit/fwnode.c:135-145): assign
/// a test-managed software node to a device and return 0 on success, a
/// negative error number on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kunit_device_add_software_node_rs(
    test: *mut bindings::kunit,
    dev: *mut bindings::device,
    node: *const bindings::software_node,
) -> c_int {
    // SAFETY: `dev` and `node` follow the `device_add_software_node()`
    // contract; the device model makes `node` the secondary firmware node
    // of `dev`.
    let ret = unsafe { bindings::device_add_software_node(dev, node) };
    if ret != 0 {
        return ret;
    }
    // SAFETY: `test` is the live test context; on failure
    // `kunit_add_action_or_reset()` already ran the wrapper on `dev`,
    // exactly like the C body's reset semantics.
    unsafe {
        bindings::kunit_add_action_or_reset(
            test,
            Some(device_remove_software_node_wrapper),
            dev.cast(),
        )
    }
}
