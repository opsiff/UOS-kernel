// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the lightweight single-linked queue, the C ABI
//! facade for `lib/lwq.c`.
//!
//! `lib/lwq.c` cannot call the Rust API directly: it goes through these
//! `extern "C"` symbols, and it keeps doing so, because the C file carries
//! the `EXPORT_SYMBOL_GPL()`s.  With `CONFIG_RUST=n` the original C
//! implementation in `lib/lwq.c` is used instead, so a kernel without Rust
//! support still links.
//!
//! The two entry points mirror `__lwq_dequeue()` (lib/lwq.c:19-37) and
//! `lwq_dequeue_all()` (lib/lwq.c:49-66).  The embedded `spinlock_t` and the
//! llist staging are the same C objects the header API operates on; the
//! header static inlines stay in C in both states and keep the ABI.

use core::ptr::null_mut;

use crate::bindings;

/// __lwq_dequeue(), C ABI entry point, see include/linux/lwq.h.
///
/// Dequeue the first (oldest) entry.  The spinlock serializes the staging
/// refresh only; callers still must use the queue from one consumer context,
/// as the C implementation documents.
///
/// # Safety
///
/// `q` must point to an initialized `struct lwq`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __lwq_dequeue_rs(q: *mut bindings::lwq) -> *mut bindings::llist_node {
    // SAFETY: `q` is an initialized `lwq` per the contract; `lwq_empty`
    // carries the acquire barrier pairing with the enqueue side.
    if unsafe { bindings::lwq_empty(q) } {
        return null_mut();
    }
    // SAFETY: `q->lock` is a valid spinlock; the pair mirrors lib/lwq.c:22
    // and :36.
    unsafe { bindings::spin_lock(&raw mut (*q).lock) };
    // SAFETY: `q` is valid for the whole call and we hold the spinlock.
    let mut this = unsafe { (*q).ready };
    if this.is_null() && !unsafe { bindings::llist_empty(&raw mut (*q).new) } {
        // Ensure the queue does not appear transiently empty (lib/lwq.c:28).
        // SAFETY: release store to `q->ready`, under the spinlock.
        unsafe { bindings::lwq_store_ready_release(q, 1usize as *mut bindings::llist_node) };
        // SAFETY: the llist accessors operate on `q->new`, under the spinlock.
        this = unsafe { bindings::llist_reverse_order(bindings::llist_del_all(&raw mut (*q).new)) };
        if this.is_null() {
            // SAFETY: plain store, under the spinlock (lib/lwq.c:32).
            unsafe { (*q).ready = null_mut() };
        }
    }
    if !this.is_null() {
        // SAFETY: `this` is a node of the staged ready chain.
        let next = unsafe { bindings::llist_next(this) };
        // SAFETY: plain store, under the spinlock (lib/lwq.c:34).
        unsafe { (*q).ready = next };
    }
    // SAFETY: pairs with the spin_lock above.
    unsafe { bindings::spin_unlock(&raw mut (*q).lock) };
    this
}

/// lwq_dequeue_all(), C ABI entry point, see include/linux/lwq.h.
///
/// Dequeue all currently enqueued objects as one detached chain, the
/// least-recently enqueued object first (lib/lwq.c:44-47).
///
/// # Safety
///
/// `q` must point to an initialized `struct lwq`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lwq_dequeue_all_rs(q: *mut bindings::lwq) -> *mut bindings::llist_node {
    // SAFETY: as in __lwq_dequeue_rs.
    if unsafe { bindings::lwq_empty(q) } {
        return null_mut();
    }
    // SAFETY: as in __lwq_dequeue_rs; the pair mirrors lib/lwq.c:56 and :60.
    unsafe { bindings::spin_lock(&raw mut (*q).lock) };
    // SAFETY: under the spinlock, mirrors lib/lwq.c:57-59.
    let mut r = unsafe { (*q).ready };
    unsafe { (*q).ready = null_mut() };
    let t = unsafe { bindings::llist_del_all(&raw mut (*q).new) };
    // SAFETY: pairs with the spin_lock above.
    unsafe { bindings::spin_unlock(&raw mut (*q).lock) };
    // Append the reversed enqueue list after the last node of the detached
    // chain (lib/lwq.c:62-65, the ep walk over &(*ep)->next).
    if r.is_null() {
        r = unsafe { bindings::llist_reverse_order(t) };
    } else {
        let mut last = r;
        // SAFETY: the chain is detached; its nodes are owned by this call.
        while !unsafe { (*last).next }.is_null() {
            last = unsafe { (*last).next };
        }
        // SAFETY: `last` is the final node of the detached chain.
        unsafe { (*last).next = bindings::llist_reverse_order(t) };
    }
    r
}
