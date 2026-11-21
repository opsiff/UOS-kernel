// SPDX-License-Identifier: GPL-2.0
//! Device Tree "fixed-partitions" partition parser.
//!
//! The rules mirror block/partitions/of.c one for one; comments here only
//! record why a rule exists or where behaviour is subtle. Every constant is
//! anchored back to the C source.

use core::ffi::{c_int, c_void};

use kernel::bindings;

/// Bytes per sector: 1 << SECTOR_SHIFT, SECTOR_SHIFT 9 (include/linux/blkdev.h).
const SECTOR_SIZE: u64 = 512;

/// Records one partition the way add_of_partition() in of.c does: the shim
/// calls put_partition(), sets ADDPART_FLAG_READONLY, copies the volname and
/// prints the "(%s)" pp_buf text.
pub type EmitFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    slot: c_int,
    from: u64,
    size: u64,
    ro: bool,
    name: *const u8,
);

fn validate_of_partition(np: *mut bindings::device_node) -> c_int {
    let mut len: c_int = 0;
    // SAFETY: np is a child returned by of_get_next_child() with its refcount
    // held (see parse()); the property name is a static NUL-terminated byte
    // string. (of.c passes a slot argument this function never reads, so it
    // is omitted here.)
    let reg = unsafe { bindings::of_get_property_u8(np, b"reg\0".as_ptr(), &mut len) }
        .cast::<bindings::__be32>();
    let a_cells = unsafe { bindings::of_n_addr_cells(np) };
    let s_cells = unsafe { bindings::of_n_size_cells(np) };

    // Make sure reg len matches the expected addr + size cells (of.c).
    if len / 4 != a_cells + s_cells {
        return -(bindings::EINVAL as c_int);
    }

    // Validate offset conversion from bytes to sectors. The length check
    // above guarantees a_cells + s_cells cells are present; when a_cells is
    // 0 the helper never dereferences the pointer because its loop has no
    // iterations (include/linux/of.h).
    // SAFETY: reg points at the checked cell range.
    let offset = unsafe { bindings::of_read_number(reg, a_cells) };
    if offset % SECTOR_SIZE != 0 {
        return -(bindings::EINVAL as c_int);
    }

    // Validate size conversion from bytes to sectors. reg + a_cells lands
    // exactly at the s_cells size cells (or does not move when a_cells is 0).
    // SAFETY: same cell-range guarantee as above.
    let size = unsafe { bindings::of_read_number(reg.add(a_cells as usize), s_cells) };
    if size == 0 || size % SECTOR_SIZE != 0 {
        return -(bindings::EINVAL as c_int);
    }

    0
}

fn add_of_partition(np: *mut bindings::device_node, slot: c_int, ctx: *mut c_void, emit: EmitFn) {
    let mut len: c_int = 0;
    // SAFETY: np is a child with its refcount held (see parse()); property
    // names are static NUL-terminated byte strings.
    let reg = unsafe { bindings::of_get_property_u8(np, b"reg\0".as_ptr(), &mut len) }
        .cast::<bindings::__be32>();
    let a_cells = unsafe { bindings::of_n_addr_cells(np) };
    let s_cells = unsafe { bindings::of_n_size_cells(np) };

    // Convert bytes to sector size (of.c). The validate pass above ran on
    // this node, so both divisions are exact.
    // SAFETY: reg points at the cell range the validate pass checked.
    let offset = unsafe { bindings::of_read_number(reg, a_cells) } / SECTOR_SIZE;
    // SAFETY: reg + a_cells points at the s_cells size cells, same argument
    // as validate_of_partition().
    let size =
        unsafe { bindings::of_read_number(reg.add(a_cells as usize), s_cells) } / SECTOR_SIZE;

    let ro = unsafe { bindings::of_property_read_bool_u8(np, b"read-only\0".as_ptr()) };

    // Follow MTD label logic: search for the label property, fall back to the
    // node name if not found (of.c).
    let mut partname =
        unsafe { bindings::of_get_property_u8(np, b"label\0".as_ptr(), &mut len) }.cast::<u8>();
    if partname.is_null() {
        partname =
            unsafe { bindings::of_get_property_u8(np, b"name\0".as_ptr(), &mut len) }.cast::<u8>();
    }

    // SAFETY: ctx is the shim's parsed_partitions state, valid for the whole
    // call; emit is the shim callback passed to rust_of_parse().
    unsafe { emit(ctx, slot, offset, size, ro, partname) };
}

fn parse(
    of_node: *mut bindings::device_node,
    limit: c_int,
    ctx: *mut c_void,
    emit: EmitFn,
) -> c_int {
    // SAFETY: of_node_get() passes NULL through unchanged, exactly like the
    // call in of_partition() (include/linux/of.h); the result holds a
    // refcount until the matching of_node_put() below.
    let partitions_np = unsafe { bindings::of_node_get(of_node) };

    // SAFETY: partitions_np is NULL or a node whose refcount we hold;
    // "fixed-partitions" is a static NUL-terminated string.
    if partitions_np.is_null()
        || unsafe {
            bindings::of_device_is_compatible_u8(partitions_np, b"fixed-partitions\0".as_ptr())
        } == 0
    {
        // SAFETY: of_node_put(NULL) is a no-op (of.h).
        unsafe { bindings::of_node_put(partitions_np) };
        return 0;
    }

    // Validate partition offset and size (of.c). of.c counts a slot here
    // but its validate_of_partition() never reads it, so the counter is dead
    // there too and is omitted. of_get_next_child() returns each child with
    // a refcount held and consumes the previous child's refcount, exactly
    // like the for_each_child_of_node() macro in of.c.
    // SAFETY: every np holds a refcount while in scope; the next call
    // consumes the previous np, so no child is leaked or double-released.
    let mut np = unsafe { bindings::of_get_next_child(partitions_np, core::ptr::null_mut()) };
    while !np.is_null() {
        if validate_of_partition(np) != 0 {
            // SAFETY: np and partitions_np both hold refcounts we own.
            unsafe {
                bindings::of_node_put(np);
                bindings::of_node_put(partitions_np);
            }
            return -1;
        }
        np = unsafe { bindings::of_get_next_child(partitions_np, np) };
    }

    let mut slot: c_int = 1;
    // SAFETY: same ownership rules as the validate pass.
    let mut np = unsafe { bindings::of_get_next_child(partitions_np, core::ptr::null_mut()) };
    while !np.is_null() {
        if slot >= limit {
            // Same as the slot >= state->limit break in of.c: the child must
            // be released before leaving the loop.
            unsafe { bindings::of_node_put(np) };
            break;
        }
        add_of_partition(np, slot, ctx, emit);
        slot += 1;
        np = unsafe { bindings::of_get_next_child(partitions_np, np) };
    }

    // SAFETY: partitions_np still holds the refcount taken at entry.
    unsafe { bindings::of_node_put(partitions_np) };
    1
}

/// Entry point called from the C shim.
///
/// # Safety
/// `of_node` must be NULL or point to a valid device_node; `ctx` and
/// `emit` must stay valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn rust_of_parse(
    of_node: *mut bindings::device_node,
    limit: c_int,
    ctx: *mut c_void,
    emit: Option<EmitFn>,
) -> c_int {
    let emit = match emit {
        Some(f) => f,
        None => return 0,
    };
    parse(of_node, limit, ctx, emit)
}
