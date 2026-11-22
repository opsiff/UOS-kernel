// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the generic timer queue, the C ABI facade for
//! `lib/timerqueue.c`.
//!
//! `lib/timerqueue.c` cannot call the Rust API directly: it goes through
//! these `extern "C"` symbols, and it keeps doing so, because the C file
//! carries the `EXPORT_SYMBOL_GPL()`s.  With `CONFIG_RUST=n` the original C
//! implementation in `lib/timerqueue.c` is used instead, so a kernel
//! without Rust support still links.
//!
//! The four entry points mirror `timerqueue_add()` (lib/timerqueue.c:35-40),
//! `timerqueue_del()` (lib/timerqueue.c:53-60),
//! `timerqueue_iterate_next()` (lib/timerqueue.c:73-83) and
//! `timerqueue_linked_add()` (lib/timerqueue.c:94-97) of the baseline
//! commit.  The `timerqueue_node` / `timerqueue_head` /
//! `timerqueue_linked_node` / `timerqueue_linked_head` layouts come from
//! bindgen (`include/linux/timerqueue_types.h`): the hrtimer and rtc
//! callers own that memory, so the two sides cannot disagree on layout.
//! The header static inlines stay C in both states and keep the ABI.
//!
//! # Divergence from C
//!
//! The two `WARN_ON_ONCE()` calls become `pr_warn_once!()`: the C side
//! emits a full WARN header with a stack trace, the Rust macro prints a
//! one-line message and fires once per callsite the same way
//! (rust/kernel/font_cursor.rs documents the same substitution).

use crate::bindings;

/// `__node_2_tq()` (lib/timerqueue.c:17-18): `container_of()` for the
/// `node` member of `struct timerqueue_node`.
///
/// The timer queue embeds the `rb_node` as the first member, so the
/// subtraction is zero today, but it is spelled with `offset_of!` so the
/// code stays correct if the layout ever changes.
unsafe fn tq_node_of(rb: *mut bindings::rb_node) -> *mut bindings::timerqueue_node {
    // SAFETY: `offset_of!` is compile-time arithmetic; the caller guarantees
    // that `rb` points at the `node` member of a live `timerqueue_node`,
    // so `byte_sub` stays within the same allocation.
    unsafe { rb.byte_sub(core::mem::offset_of!(bindings::timerqueue_node, node)) }
        .cast::<bindings::timerqueue_node>()
}

/// `__timerqueue_less()` (lib/timerqueue.c:20-22): the `less` callback
/// for `rb_add_cached()`.
unsafe extern "C" fn timerqueue_less(
    a: *mut bindings::rb_node,
    b: *const bindings::rb_node,
) -> bool {
    // SAFETY: both pointers point at `rb_node`s that are members of live
    // `timerqueue_node`s, per the `rb_add_cached()` contract; the
    // `expires` reads match the C comparison.
    unsafe { (*tq_node_of(a)).expires < (*tq_node_of(b.cast_mut())).expires }
}

/// timerqueue_add(), C ABI entry point, see include/linux/timerqueue.h.
///
/// Adds the timer node to the timer queue, sorted by the node's `expires`
/// value.  Returns `true` if the newly added timer is the first expiring
/// timer in the queue (lib/timerqueue.c:35-40).
///
/// # Safety
///
/// `head` must point to an initialized `timerqueue_head` and `node` to a
/// `timerqueue_node` that is not already queued, exactly as the C
/// implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn timerqueue_add_rs(
    head: *mut bindings::timerqueue_head,
    node: *mut bindings::timerqueue_node,
) -> bool {
    // The C code warns when a node that is already queued is added again
    // (WARN_ON_ONCE at lib/timerqueue.c:38); see the crate-level divergence
    // note.
    // SAFETY: `node` is valid per the contract; the helper only reads the
    // `__rb_parent_color` field (include/linux/rbtree.h RB_EMPTY_NODE).
    if !unsafe { bindings::rb_empty_node(&raw mut (*node).node) } {
        crate::pr_warn_once!("timerqueue: node already queued\n");
    }
    // SAFETY: `node->node` is not linked into any tree and `head->rb_root`
    // is a valid cached root; `timerqueue_less` compares the `expires`
    // fields, matching the C code.
    !unsafe {
        bindings::rb_add_cached(
            &raw mut (*node).node,
            &raw mut (*head).rb_root,
            Some(timerqueue_less),
        )
    }
    .is_null()
}

/// timerqueue_del(), C ABI entry point, see include/linux/timerqueue.h.
///
/// Removes the timer node from the timer queue.  Returns `true` if the
/// queue is not empty after the remove (lib/timerqueue.c:53-60).
///
/// # Safety
///
/// `head` must point to an initialized `timerqueue_head` and `node` to a
/// `timerqueue_node` currently queued on it, exactly as the C
/// implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn timerqueue_del_rs(
    head: *mut bindings::timerqueue_head,
    node: *mut bindings::timerqueue_node,
) -> bool {
    // The C code warns when a node that is not queued is removed
    // (WARN_ON_ONCE at lib/timerqueue.c:55); see the crate-level divergence
    // note.
    // SAFETY: `node` is valid per the contract; see timerqueue_add_rs().
    if unsafe { bindings::rb_empty_node(&raw mut (*node).node) } {
        crate::pr_warn_once!("timerqueue: node not queued\n");
    }
    // SAFETY: `node->node` is linked into `head->rb_root`; the pair
    // mirrors lib/timerqueue.c:57-59.
    unsafe {
        bindings::rb_erase_cached(&raw mut (*node).node, &raw mut (*head).rb_root);
        bindings::rb_clear_node(&raw mut (*node).node);
    }
    // SAFETY: plain read of the cached root, the queue is not modified
    // concurrently per the no-locking contract; mirrors RB_EMPTY_ROOT at
    // lib/timerqueue.c:60.
    !unsafe { bindings::rb_empty_root(&raw const (*head).rb_root.rb_root) }
}

/// timerqueue_iterate_next(), C ABI entry point, see
/// include/linux/timerqueue.h.
///
/// Returns the timer that is after the provided timer, without modifying
/// the list.  `NULL` when `node` is `NULL` or is the last entry
/// (lib/timerqueue.c:73-83).
///
/// # Safety
///
/// `node` must be either `NULL` or point to a `timerqueue_node`
/// currently queued on a `timerqueue_head`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn timerqueue_iterate_next_rs(
    node: *mut bindings::timerqueue_node,
) -> *mut bindings::timerqueue_node {
    if node.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `node` is valid and queued per the contract; `rb_next()`
    // walks the tree.
    let next = unsafe { bindings::rb_next(&raw const (*node).node) };
    if next.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `next` is an `rb_node` member of a `timerqueue_node` per
    // the container_of() contract, lib/timerqueue.c:80-82.
    unsafe { tq_node_of(next) }
}

/// `__node_2_tq_linked()` (lib/timerqueue.c:86-87): `container_of()`
/// for the `node` member of `struct timerqueue_linked_node`.
///
/// The C spelling applies `container_of()` twice (`rb_entry()` into
/// `rb_node_linked`, then into `timerqueue_linked_node`); both
/// members are the first field of their containers
/// (include/linux/rbtree_types.h and timerqueue_types.h), so the two
/// subtractions are zero today and collapse into this single
/// `offset_of!`, which stays correct if the layout ever changes.
unsafe fn tq_linked_node_of(rb: *mut bindings::rb_node) -> *mut bindings::timerqueue_linked_node {
    // SAFETY: as in tq_node_of().
    unsafe {
        rb.byte_sub(core::mem::offset_of!(
            bindings::timerqueue_linked_node,
            node
        ))
    }
    .cast::<bindings::timerqueue_linked_node>()
}

/// `__tq_linked_less()` (lib/timerqueue.c:89-92): the `less` callback
/// for `rb_add_linked()`.
unsafe extern "C" fn timerqueue_linked_less(
    a: *mut bindings::rb_node,
    b: *const bindings::rb_node,
) -> bool {
    // SAFETY: as in timerqueue_less().
    unsafe { (*tq_linked_node_of(a)).expires < (*tq_linked_node_of(b.cast_mut())).expires }
}

/// timerqueue_linked_add(), C ABI entry point, see
/// include/linux/timerqueue.h.
///
/// Adds the linked timer node to the linked timer queue, sorted by the
/// node's `expires` value.  Returns `true` when `node` is the new
/// leftmost entry (lib/timerqueue.c:94-97).
///
/// # Safety
///
/// `head` must point to an initialized `timerqueue_linked_head` and
/// `node` to a `timerqueue_linked_node` that is not already queued.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn timerqueue_linked_add_rs(
    head: *mut bindings::timerqueue_linked_head,
    node: *mut bindings::timerqueue_linked_node,
) -> bool {
    // SAFETY: `node->node` is not linked into any tree and `head->rb_root`
    // is a valid linked root; the callback compares the `expires` fields,
    // matching lib/timerqueue.c:94-97.
    unsafe {
        bindings::rb_add_linked(
            &raw mut (*node).node,
            &raw mut (*head).rb_root,
            Some(timerqueue_linked_less),
        )
    }
}
