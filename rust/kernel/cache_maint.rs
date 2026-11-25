// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the generic memory system cache maintenance
//! framework, the C ABI facade for `lib/cache_maint.c`.
//!
//! `lib/cache_maint.c` keeps the six module exports: one
//! `EXPORT_SYMBOL_GPL()` and five `EXPORT_SYMBOL_NS_GPL()`s, three in the
//! `CACHE_COHERENCY` namespace and two in `DEVMEM`.  `rust/exports.c`
//! emits `EXPORT_SYMBOL_RUST_GPL` (rust/exports.c:14), which maps to plain
//! `EXPORT_SYMBOL_GPL`, so namespaced exports have no Rust equivalent: the
//! C file keeps the export lines and forwards to the `_rs` entry points
//! below, the `lib/sort.c` permanent-C-side-export shape applied to the
//! GPL-only namespaced exports.  With `CONFIG_RUST=n` the original C
//! implementation under the `#else` is used instead, so a kernel without
//! Rust support still links.
//!
//! The six entry points mirror `cache_coherency_ops_instance_put()`
//! (lib/cache_maint.c:86-89), `_cache_coherency_ops_instance_alloc()`
//! (lib/cache_maint.c:135-153), `cache_coherency_ops_instance_register()`
//! (lib/cache_maint.c:156-162),
//! `cache_coherency_ops_instance_unregister()`
//! (lib/cache_maint.c:165-169), `cpu_cache_invalidate_memregion()`
//! (lib/cache_maint.c:172-175) and
//! `cpu_cache_has_invalidate_memregion()` (lib/cache_maint.c:184-188).
//! The line numbers point at the `#else` body of the two-state shell (the
//! byte-identical baseline fallback).  The `cache_coherency_ops_inst` /
//! `cache_coherency_ops` / `cc_inval_params` layouts come from bindgen
//! (`include/linux/cache_coherency.h`): the driver callers own that memory
//! (see the header's `cache_coherency_ops_instance_alloc()` wrapper), so
//! the two sides cannot disagree on layout.  The `kref`/`list`/`rwsem`
//! primitives are the same C objects the header API operates on.
//!
//! The framework list and the reader/writer lock are file-static in the
//! baseline C file.  With `CONFIG_RUST=y` their storage lives in
//! `rust/helpers/cache_maint.c`, and the two accessors
//! `cache_maint_list_head()` / `cache_maint_list_lock()` hand the
//! pointers to this module (a pointer-accessor bridge over C-owned storage;
//! `debug_locks` keeps its globals C-owned and binds them directly, this
//! unit exposes its two file-static objects through accessors because no
//! header declares them).  The accessors stay out-of-line calls (not
//! `__rust_helper`): clang rejects an always-inline function that
//! references a file-static object with `-Wstatic-in-inline`, the
//! `rust/helpers/interval_tree.c` shape.  The same helper file bridges
//! the five C items
//! bindgen cannot turn into callable functions: `kzalloc` (a macro over
//! `kzalloc_noprof`) and the static inline `kref_init`/`kref_put`/
//! `list_add`/`list_del` (the `rust/helpers/lwq.c` convention).  The
//! module is not gated on `CONFIG_GENERIC_CPU_CACHE_MAINTENANCE`: only
//! arm64 selects that symbol today, and an unconditional module keeps the
//! Rust core compiled (and provable via `nm vmlinux`) in the x86_64
//! gate-B builds, the `cmpxchg_emu` shape.
//!
//! # Removal path
//!
//! The C implementation can be deleted once the consumers no longer
//! reference it in the `CONFIG_RUST=n` configuration:
//!
//! 1. No call sites left: `git grep -nwF -e
//!    cache_coherency_ops_instance_put -e
//!    _cache_coherency_ops_instance_alloc -e
//!    cache_coherency_ops_instance_register -e
//!    cache_coherency_ops_instance_unregister -e
//!    cpu_cache_invalidate_memregion -e
//!    cpu_cache_has_invalidate_memregion -- '*.c' '*.h'` must show only
//!    `include/linux/cache_coherency.h`, `include/linux/memregion.h`,
//!    `lib/cache_maint.c` and `arch/x86/mm/pat/set_memory.c` (the x86
//!    arch definition, a separate unit).  Current: 5 consumer files
//!    (drivers/cache/hisi_soc_hha.c, arch/x86/mm/pat/set_memory.c,
//!    drivers/cxl/core/region.c, drivers/nvdimm/region.c,
//!    drivers/nvdimm/region_devs.c).
//! 2. The framework object is no longer built: `git grep -n cache_maint --
//!    lib/Makefile` must print only the removal, currently the
//!    `obj-$(CONFIG_GENERIC_CPU_CACHE_MAINTENANCE)` line.
//! 3. The transitional `_rs` names are gone:
//!    `git grep -nE '(_cache_coherency_ops_instance_alloc|cache_coherency_ops_instance_(put|register|unregister)|cpu_cache_(invalidate|has_invalidate)_memregion)_rs' -- rust/ lib/ include/`
//!    must print nothing, and the transition-symbol registry entry is
//!    removed.
//! 4. Namespaced export ceiling: the five `EXPORT_SYMBOL_NS_GPL()` lines
//!    stay C-owned even after steps 1-3 because `rust/exports.c` emits
//!    `EXPORT_SYMBOL_RUST_GPL` only; upstream namespaced Rust export
//!    support (or a coordinator decision to change the license granularity)
//!    must land first, the `lib/sort.c` permanent-export situation.
//! 5. Module ABI: if out-of-tree modules still use the symbols, switch the
//!    functions to `#[export]` before deleting the C file so the
//!    GPL-only exports in ksymtab survive the deletion.
//!
//! # Divergence from C
//!
//! None.  The control flow, the evaluation order and the operands are
//! identical to the C baseline: same `kref_put` release chain, same
//! two-phase `list_for_each_entry` walk with first-error-wins returns,
//! same `list_add`/`list_del`/`list_empty` calls under the same reader
//! or writer lock.  Two C-side details are spelled out differently:
//! `guard(rwsem_read)` / `guard(rwsem_write)` become an explicit
//! `down_read`/`up_read` or `down_write`/`up_write` pair around the
//! locked section (same scope, same unlock on the early-return paths), and
//! the impossible null `ops->wbinv` dereference (the C baseline would
//! crash on memory corruption, `_cache_coherency_ops_instance_alloc`
//! rejects it) is an `unwrap()` panic, the BUG() equivalent.

use core::ffi::{c_int, c_void};
use core::ptr::null_mut;

use crate::bindings;
use crate::error::code::{EINVAL, ENXIO};

/// `container_of()` for the `node` member of `struct
/// cache_coherency_ops_inst`.
///
/// The `list_head` is the second member, but it is spelled with
/// `offset_of!` so the code stays correct if the layout ever changes.
unsafe fn cci_of_node(node: *mut bindings::list_head) -> *mut bindings::cache_coherency_ops_inst {
    // SAFETY: `offset_of!` is compile-time arithmetic; the caller guarantees
    // that `node` points at the `node` member of a live
    // `cache_coherency_ops_inst`, so `byte_sub` stays within the same
    // allocation.
    unsafe {
        node.byte_sub(core::mem::offset_of!(
            bindings::cache_coherency_ops_inst,
            node
        ))
    }
    .cast::<bindings::cache_coherency_ops_inst>()
}

/// `container_of()` for the `kref` member of `struct
/// cache_coherency_ops_inst`.
unsafe fn cci_of_kref(kref: *mut bindings::kref) -> *mut bindings::cache_coherency_ops_inst {
    // SAFETY: `offset_of!` is compile-time arithmetic; the caller guarantees
    // that `kref` points at the `kref` member of a live
    // `cache_coherency_ops_inst`, so `byte_sub` stays within the same
    // allocation.
    unsafe {
        kref.byte_sub(core::mem::offset_of!(
            bindings::cache_coherency_ops_inst,
            kref
        ))
    }
    .cast::<bindings::cache_coherency_ops_inst>()
}

/// `__cache_coherency_ops_instance_free()` (lib/cache_maint.c:79-84): the
/// `kref` release callback, free the embedding allocation.
///
/// # Safety
///
/// `kref` must point at the `kref` member of a live
/// `cache_coherency_ops_inst` whose allocation came from
/// `_cache_coherency_ops_instance_alloc`, per the `kref_put` contract.
unsafe extern "C" fn cache_coherency_ops_instance_free_rs(kref: *mut bindings::kref) {
    // SAFETY: per the contract; `kfree` releases the same allocation
    // `_cache_coherency_ops_instance_alloc` made, matching the C callback.
    unsafe { bindings::kfree(cci_of_kref(kref).cast::<c_void>()) };
}

/// `cache_coherency_ops_instance_put()` (lib/cache_maint.c:86-89): drop
/// one reference, free the instance when the last reference goes away.
///
/// # Safety
///
/// `cci` must point to a live instance whose `kref` was initialized by
/// `_cache_coherency_ops_instance_alloc()` (or an equivalent init).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cache_coherency_ops_instance_put_rs(
    cci: *mut bindings::cache_coherency_ops_inst,
) {
    // SAFETY: per the contract; `kref_put` runs the release callback above
    // when the refcount reaches zero, the same call the C baseline makes
    // (lib/cache_maint.c:88).
    unsafe {
        bindings::kref_put(
            &raw mut (*cci).kref,
            Some(cache_coherency_ops_instance_free_rs),
        )
    };
}

/// `cache_inval_one()` (lib/cache_maint.c:92-98): run one instance's
/// `wbinv`.
///
/// # Safety
///
/// The caller holds the framework read lock; `cci` is an instance on the
/// framework list (or in the being-invalidated walk).
unsafe fn cache_inval_one(
    cci: *mut bindings::cache_coherency_ops_inst,
    data: *mut bindings::cc_inval_params,
) -> c_int {
    // SAFETY: per the contract.
    let ops = unsafe { (*cci).ops };
    if ops.is_null() {
        return EINVAL.to_errno();
    }
    // SAFETY: `wbinv` is non-null for every instance obtained from
    // `_cache_coherency_ops_instance_alloc` (lib/cache_maint.c:141 rejects
    // a null `wbinv`).  The C baseline dereferences the function pointer
    // directly, so a null value there is memory corruption that the C side
    // crashes on; the `unwrap()` panic (BUG()) is the equivalent on that
    // impossible path.
    unsafe { ((*ops).wbinv.unwrap())(cci, data) }
}

/// `cache_inval_done_one()` (lib/cache_maint.c:100-109): run one
/// instance's `done` completion check, skipping instances without one.
///
/// # Safety
///
/// The caller holds the framework read lock; `cci` is an instance on the
/// framework list.
unsafe fn cache_inval_done_one(cci: *mut bindings::cache_coherency_ops_inst) -> c_int {
    // SAFETY: per the contract.
    let ops = unsafe { (*cci).ops };
    if ops.is_null() {
        return EINVAL.to_errno();
    }
    // SAFETY: `done` is an optional callback; the `None` case mirrors the
    // C `if (!cci->ops->done) return 0;` check (lib/cache_maint.c:105).
    let done = unsafe { (*ops).done };
    if done.is_none() {
        return 0;
    }
    // SAFETY: `done` is non-null here, checked above; the call mirrors
    // lib/cache_maint.c:108.
    unsafe { done.unwrap()(cci) }
}

/// `cache_invalidate_memregion()` (lib/cache_maint.c:111-133): the
/// two-phase walk over every registered instance, first error wins.
///
/// # Safety
///
/// The caller holds the framework read lock.
unsafe fn cache_invalidate_memregion_impl(addr: bindings::phys_addr_t, size: usize) -> c_int {
    let mut params = bindings::cc_inval_params { addr, size };
    // SAFETY: the head pointer comes from the helper-owned list sentinel.
    let head = unsafe { bindings::cache_maint_list_head() };
    // The C baseline returns -ENXIO when the list is empty: ret starts at
    // -ENXIO and only the two walks overwrite it (lib/cache_maint.c:111-133).
    let mut ret = ENXIO.to_errno();

    // First phase: kick off the invalidation on every instance, in list
    // order, the same walk as C's first list_for_each_entry.
    // SAFETY: the `next` reads match the C loop; `cci_of_node` requires
    // each node to be the `node` member of a live instance, which
    // registration guarantees.
    let mut pos = unsafe { (*head).next };
    while pos != head {
        let cci = unsafe { cci_of_node(pos) };
        ret = unsafe { cache_inval_one(cci, &raw mut params) };
        if ret != 0 {
            return ret;
        }
        pos = unsafe { (*pos).next };
    }

    // Second phase: wait for completion on every instance, the same walk as
    // C's second list_for_each_entry.
    // SAFETY: as above.
    let mut pos = unsafe { (*head).next };
    while pos != head {
        let cci = unsafe { cci_of_node(pos) };
        ret = unsafe { cache_inval_done_one(cci) };
        if ret != 0 {
            return ret;
        }
        pos = unsafe { (*pos).next };
    }

    ret
}

/// `_cache_coherency_ops_instance_alloc()` (lib/cache_maint.c:135-153):
/// allocate and initialize one ops instance.
///
/// Returns null when `ops` is null, when `ops->wbinv` is null, or when
/// the allocation fails.
///
/// # Safety
///
/// `ops` must be null or point to a `cache_coherency_ops` whose function
/// pointers stay valid for the instance lifetime (only their values are
/// read here).  `size` must be at least
/// `sizeof(struct cache_coherency_ops_inst)` and cover the driver's
/// embedding structure, matching the `cache_coherency_ops_instance_alloc()`
/// header wrapper.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _cache_coherency_ops_instance_alloc_rs(
    ops: *const bindings::cache_coherency_ops,
    size: usize,
) -> *mut bindings::cache_coherency_ops_inst {
    // SAFETY: `ops` may be null; the short-circuit `||` matches C's
    // `!ops || !ops->wbinv` (lib/cache_maint.c:141), so the dereference
    // only happens when `ops` is non-null.
    if ops.is_null() || unsafe { (*ops).wbinv }.is_none() {
        return null_mut();
    }
    // SAFETY: `kzalloc` allocates and zeroes `size` bytes with
    // GFP_KERNEL, the same call the C baseline makes
    // (lib/cache_maint.c:144).
    let cci = unsafe { bindings::kzalloc(size, bindings::GFP_KERNEL) }
        .cast::<bindings::cache_coherency_ops_inst>();
    if cci.is_null() {
        return null_mut();
    }
    // SAFETY: `cci` points at `size` bytes of zeroed memory, so all
    // three field writes are valid; this is lib/cache_maint.c:148-150
    // verbatim.
    unsafe {
        (*cci).ops = ops;
        bindings::INIT_LIST_HEAD(&raw mut (*cci).node);
        bindings::kref_init(&raw mut (*cci).kref);
    }
    cci
}

/// `cache_coherency_ops_instance_register()` (lib/cache_maint.c:156-162):
/// add the instance to the framework list.
///
/// # Safety
///
/// `cci` must point to a live instance whose `node` is initialized and
/// not already on a list.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cache_coherency_ops_instance_register_rs(
    cci: *mut bindings::cache_coherency_ops_inst,
) -> c_int {
    // SAFETY: the lock pointer comes from the helper-owned semaphore.
    unsafe { bindings::down_write(bindings::cache_maint_list_lock()) };
    // SAFETY: `cci->node` is an initialized, detached list node; the C
    // baseline adds it after the sentinel (lib/cache_maint.c:159).
    unsafe { bindings::list_add(&raw mut (*cci).node, bindings::cache_maint_list_head()) };
    // SAFETY: pairs with the down_write above.
    unsafe { bindings::up_write(bindings::cache_maint_list_lock()) };
    0
}

/// `cache_coherency_ops_instance_unregister()` (lib/cache_maint.c:165-169):
/// remove the instance from the framework list.
///
/// # Safety
///
/// `cci` must point to a live instance whose `node` is on the framework
/// list, the same precondition as C's `list_del` (lib/cache_maint.c:168).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cache_coherency_ops_instance_unregister_rs(
    cci: *mut bindings::cache_coherency_ops_inst,
) {
    // SAFETY: the lock pointer comes from the helper-owned semaphore.
    unsafe { bindings::down_write(bindings::cache_maint_list_lock()) };
    // SAFETY: per the contract.
    unsafe { bindings::list_del(&raw mut (*cci).node) };
    // SAFETY: pairs with the down_write above.
    unsafe { bindings::up_write(bindings::cache_maint_list_lock()) };
}

/// `cpu_cache_invalidate_memregion()` (lib/cache_maint.c:172-175): drop
/// cached data for the physical range through every registered instance.
///
/// Returns the value the C baseline propagates: 0 on success through the
/// instances, the first negative error from an instance, or -ENXIO when no
/// instance is registered.
///
/// # Safety
///
/// There are no safety requirements on the caller beyond the public ABI
/// contract of `cpu_cache_invalidate_memregion` (see
/// include/linux/memregion.h).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpu_cache_invalidate_memregion_rs(
    start: bindings::phys_addr_t,
    len: usize,
) -> c_int {
    // SAFETY: the lock pointer comes from the helper-owned semaphore.
    unsafe { bindings::down_read(bindings::cache_maint_list_lock()) };
    let ret = unsafe { cache_invalidate_memregion_impl(start, len) };
    // SAFETY: pairs with the down_read above; the C baseline's
    // guard(rwsem_read) runs the same unlock on every exit path.
    unsafe { bindings::up_read(bindings::cache_maint_list_lock()) };
    ret
}

/// `cpu_cache_has_invalidate_memregion()` (lib/cache_maint.c:184-188):
/// true when at least one instance is registered.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cpu_cache_has_invalidate_memregion_rs() -> bool {
    // SAFETY: the lock pointer comes from the helper-owned semaphore.
    unsafe { bindings::down_read(bindings::cache_maint_list_lock()) };
    // SAFETY: `list_empty` reads the sentinel under the read lock, matching
    // C's list_empty (lib/cache_maint.c:187).
    let empty = unsafe { bindings::list_empty(bindings::cache_maint_list_head()) };
    // SAFETY: pairs with the down_read above.
    unsafe { bindings::up_read(bindings::cache_maint_list_lock()) };
    empty == 0
}
