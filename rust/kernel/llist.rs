// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the lock-less NULL-terminated single linked
//! list, the C ABI facade for `lib/llist.c`.
//!
//! `lib/llist.c` cannot call the Rust API directly: it goes through these
//! `extern "C"` symbols, and it keeps doing so, because the C file
//! carries the `EXPORT_SYMBOL_GPL()`s.  With `CONFIG_RUST=n` the original
//! C implementation in `lib/llist.c` is used instead, so a kernel without
//! Rust support still links.
//!
//! The three entry points mirror `llist_del_first()` (lib/llist.c:31-43),
//! `llist_del_first_this()` (lib/llist.c:57-72) and
//! `llist_reverse_order()` (lib/llist.c:81-93) of the baseline commit.
//! All three exports are GPL-only, so the C file is kept as the ABI
//! carrier.  The `llist_head` / `llist_node` layouts come from bindgen
//! (`include/linux/llist.h`): the header static inlines (`llist_add`,
//! `llist_add_batch`, `llist_del_all`, `llist_empty`, `llist_next` and
//! the init/for_each helpers) stay C in both states, they are the ABI
//! carrier, and the many in-tree consumers own that memory, so the two
//! sides cannot disagree on layout.
//!
//! The `_rs` symbols are denylisted in the `rust_exports` filter of
//! rust/Makefile: the C shell owns the ABI, so the Rust halves must not
//! add a second GPL-only ksymtab entry (the same shape as
//! `__lwq_dequeue_rs` and `timerqueue_add_rs`).
//!
//! # Divergence from C
//!
//! None.  Each body maps one-to-one onto the C code: the acquire load of
//! `head->first` pairs with the producers' stores, the `try_cmpxchg` retry
//! loop updates the expected pointer on failure exactly like the C
//! `try_cmpxchg(&head->first, &entry, next)`, and the reversal loop uses
//! the same plain loads and stores as the C body (no `READ_ONCE` there).

use core::ffi::c_void;
use core::ptr::null_mut;

use crate::bindings;

/// `llist_del_first()`, C ABI entry point, see include/linux/llist.h.
///
/// Deletes and returns the first entry of the lock-less list, the newest
/// added one, or `NULL` if the list is empty (lib/llist.c:31-43).
///
/// # Safety
///
/// `head` must point to an initialized `llist_head`, and only one
/// `llist_del_first` user may run simultaneously with the multiple
/// `llist_add` producers, exactly as the C implementation documents.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn llist_del_first_rs(
    head: *mut bindings::llist_head,
) -> *mut bindings::llist_node {
    // SAFETY: `head` points to an initialized `llist_head`; the acquire
    // load pairs with the producers' stores, as in the C code
    // (lib/llist.c:35).
    let mut entry: *mut bindings::llist_node = unsafe {
        bindings::atomic_ptr_read_acquire((&raw mut (*head).first).cast::<*const c_void>())
    }
    .cast::<bindings::llist_node>()
    .cast_mut();
    loop {
        if entry.is_null() {
            return null_mut();
        }
        // SAFETY: `entry` is a queued node, so its `next` field is
        // readable; READ_ONCE mirrors the C code (lib/llist.c:39).
        let next =
            unsafe { bindings::atomic_ptr_read((&raw mut (*entry).next).cast::<*const c_void>()) };
        let mut old: *const c_void = entry.cast::<c_void>();
        // SAFETY: try_cmpxchg on `head->first` with the loaded `entry`; on
        // failure the helper stores the current head into `old`, exactly
        // like the C code (lib/llist.c:40).
        if unsafe {
            bindings::atomic_ptr_try_cmpxchg(
                (&raw mut (*head).first).cast::<*const c_void>(),
                &raw mut old,
                next,
            )
        } {
            return entry;
        }
        entry = old.cast::<bindings::llist_node>().cast_mut();
    }
}

/// `llist_del_first_this()`, C ABI entry point, see include/linux/llist.h.
///
/// Deletes `this` if it is the first entry of the lock-less list and
/// returns `true`, or returns `false` without touching the list
/// (lib/llist.c:57-72).
///
/// # Safety
///
/// `head` must point to an initialized `llist_head`; `this` must point to
/// a `llist_node`.  Multiple callers may run concurrently with multiple
/// `llist_add` callers, providing all callers offer a different `this`,
/// exactly as the C implementation documents.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn llist_del_first_this_rs(
    head: *mut bindings::llist_head,
    this: *mut bindings::llist_node,
) -> bool {
    // SAFETY: `head` points to an initialized `llist_head`; the acquire
    // load orders against the producers' stores (lib/llist.c:63).
    let mut entry: *mut bindings::llist_node = unsafe {
        bindings::atomic_ptr_read_acquire((&raw mut (*head).first).cast::<*const c_void>())
    }
    .cast::<bindings::llist_node>()
    .cast_mut();
    loop {
        if entry != this {
            return false;
        }
        // SAFETY: `entry` equals `this`, a node the caller provides, so its
        // `next` field is readable (lib/llist.c:67).
        let next =
            unsafe { bindings::atomic_ptr_read((&raw mut (*entry).next).cast::<*const c_void>()) };
        let mut old: *const c_void = entry.cast::<c_void>();
        // SAFETY: try_cmpxchg on `head->first` with the loaded `entry`; on
        // failure the helper stores the current head into `old`
        // (lib/llist.c:68).
        if unsafe {
            bindings::atomic_ptr_try_cmpxchg(
                (&raw mut (*head).first).cast::<*const c_void>(),
                &raw mut old,
                next,
            )
        } {
            return true;
        }
        entry = old.cast::<bindings::llist_node>().cast_mut();
    }
}

/// `llist_reverse_order()`, C ABI entry point, see include/linux/llist.h.
///
/// Reverses the order of a detached `llist_node` chain and returns the new
/// first entry, the oldest added one (lib/llist.c:81-93).
///
/// # Safety
///
/// `head` must be `NULL` or point to the first node of a detached chain
/// that the caller owns for the duration of the call; no other context may
/// be modifying the chain concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn llist_reverse_order_rs(
    head: *mut bindings::llist_node,
) -> *mut bindings::llist_node {
    let mut new_head = null_mut::<bindings::llist_node>();
    let mut h = head;
    while !h.is_null() {
        let tmp = h;
        // SAFETY: `tmp` is a node of the detached chain the caller owns
        // (lib/llist.c:86); the chain is not modified concurrently.
        h = unsafe { (*tmp).next };
        // SAFETY: `tmp` is a node of the detached chain the caller owns;
        // the plain store mirrors the C body (lib/llist.c:89), which uses
        // no READ_ONCE here.
        unsafe { (*tmp).next = new_head };
        new_head = tmp;
    }
    new_head
}
