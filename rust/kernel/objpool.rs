// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the percpu ring-array object pool, the C ABI
//! facade for `lib/objpool.c`.
//!
//! `lib/objpool.c` cannot call the Rust API directly: it goes through these
//! `extern "C"` symbols, and it keeps doing so, because the C file carries
//! the `EXPORT_SYMBOL_GPL()`s.  With `CONFIG_RUST=n` the original C
//! implementation in `lib/objpool.c` is used instead, so a kernel without
//! Rust support still links.
//!
//! The four entry points mirror `objpool_init()` (lib/objpool.c:154),
//! `objpool_free()` (lib/objpool.c:198), `objpool_drop()` (lib/objpool.c:213)
//! and `objpool_fini()` (lib/objpool.c:228).  All the lib/objpool.c line
//! references below point at the preserved C bodies in the #else branch of
//! this change.  The header static inlines
//! `objpool_pop()`/`objpool_push()` stay in C in both states: they keep
//! operating on the shared `struct objpool_head` layout the consumers own,
//! so the two sides cannot disagree, and the Rust side reaches `objpool_pop()`
//! through a helper.

use core::ffi::{c_int, c_uint, c_void};
use core::mem::size_of;

use crate::bindings;
use crate::error::code::{EAGAIN, EINVAL, ENOMEM};

/// Maximum number of total objects, see OBJPOOL_NR_OBJECT_MAX.
const OBJPOOL_NR_OBJECT_MAX: c_uint = 1 << 24;

/// Maximum size of an object, see OBJPOOL_OBJECT_SIZE_MAX.
const OBJPOOL_OBJECT_SIZE_MAX: c_uint = 1 << 16;

/// ALIGN(x, sizeof(long)) as spelled in include/linux/objpool.h consumers.
fn align_up(x: usize, align: usize) -> usize {
    (x + align - 1) & !(align - 1)
}

/// roundup_pow_of_two(nr_objs): `nr_objs` itself when it already is a
/// power of two, the next power of two otherwise.
fn roundup_pow_of_two(n: c_uint) -> c_uint {
    if n.is_power_of_two() {
        n
    } else {
        1 << (c_uint::BITS - (n - 1).leading_zeros())
    }
}

/// objpool_init_percpu_slot() (lib/objpool.c:54-80): initialize one percpu
/// slot and its embedded objects.
///
/// The slot was freshly zeroed by the caller and is not yet published, so
/// all accesses are exclusive.  `objpool_slot` is a packed struct: its
/// fields must be reached through `addr_of!`/`addr_of_mut!` with
/// unaligned reads and writes, never through references.
///
/// # Safety
///
/// `pool` must point to a pool whose `capacity` and `obj_size` were set
/// by `objpool_init_rs()`, and `slot` must point to a zeroed, unpublished
/// allocation of at least
/// `size_of::<objpool_slot>() + capacity * size_of::<*mut c_void>() + obj_size * nodes`
/// bytes.
unsafe fn init_percpu_slot(
    pool: *mut bindings::objpool_head,
    slot: *mut bindings::objpool_slot,
    nodes: c_int,
    context: *mut c_void,
    objinit: bindings::objpool_init_obj_cb,
) -> c_int {
    // SAFETY: exclusive init, mirrors lib/objpool.c:60.
    let capacity = unsafe { (*pool).capacity } as u32;
    // SAFETY: exclusive write before publication (lib/objpool.c:64).
    unsafe { core::ptr::addr_of_mut!((*slot).mask).write_unaligned(capacity - 1) };

    // The object area starts right after the fixed slot header; each entry
    // cell holds the pointer of one pre-allocated object (lib/objpool.c:60).
    // SAFETY: the slot is exclusively owned; the macro only takes the
    // address of the packed field, no reference is formed.
    let entries = unsafe { core::ptr::addr_of_mut!((*slot).entries) }.cast::<*mut c_void>();
    // SAFETY: the object area is part of the caller-provided single
    // allocation, offset math mirrors lib/objpool.c:60.
    let mut obj = unsafe {
        slot.cast::<u8>()
            .add(size_of::<bindings::objpool_slot>() + capacity as usize * size_of::<*mut c_void>())
    };

    for _ in 0..nodes {
        if let Some(objinit) = objinit {
            // SAFETY: the callback contract is inherited from objpool_init().
            let rc = unsafe { objinit(obj.cast::<c_void>(), context) };
            if rc != 0 {
                return rc;
            }
        }
        // SAFETY: exclusive read of the packed fields (lib/objpool.c:72).
        let tail = unsafe { core::ptr::addr_of!((*slot).tail).read_unaligned() };
        // SAFETY: exclusive read of the packed field (lib/objpool.c:72).
        let mask = unsafe { core::ptr::addr_of!((*slot).mask).read_unaligned() };
        // SAFETY: index bounds follow from capacity roundup and mask
        // semantics (lib/objpool.c:72).
        unsafe {
            entries
                .add((tail & mask) as usize)
                .write(obj.cast::<c_void>())
        };
        // SAFETY: obj_size bytes per object (lib/objpool.c:73).
        obj = unsafe { obj.add((*pool).obj_size as usize) };
        // SAFETY: exclusive writes (lib/objpool.c:74-76).
        unsafe {
            core::ptr::addr_of_mut!((*slot).tail).write_unaligned(tail + 1);
            core::ptr::addr_of_mut!((*slot).last).write_unaligned(tail + 1);
            (*pool).nr_objs += 1;
        }
    }
    0
}

/// objpool_init_percpu_slots() (lib/objpool.c:83-138): allocate and initialize
/// the percpu slots of the pool.
///
/// # Safety
///
/// `pool` must point to a pool whose `nr_possible_cpus`, `obj_size`,
/// `capacity`, `gfp` and `cpu_slots` were set by `objpool_init_rs()`
/// and which is not yet published.
unsafe fn init_percpu_slots(
    pool: *mut bindings::objpool_head,
    nr_objs: c_int,
    context: *mut c_void,
    objinit: bindings::objpool_init_obj_cb,
) -> c_int {
    // SAFETY: pool->nr_possible_cpus was set by objpool_init_rs before this
    // call (lib/objpool.c:99).
    let nr_possible = unsafe { (*pool).nr_possible_cpus } as u32;
    // SAFETY: the helper returns nr_cpu_ids (lib/objpool.c:89).
    let nr_cpu_ids = unsafe { bindings::objpool_nr_cpu_ids() };
    let mut cpu_count: c_int = 0;

    for i in 0..nr_cpu_ids {
        // SAFETY: i is within [0, nr_cpu_ids); the helper mirrors
        // cpu_possible(i) (lib/objpool.c:95).
        if !unsafe { bindings::objpool_cpu_possible(i as c_int) } {
            continue;
        }

        // Split the objects over the possible cpus (lib/objpool.c:99-102).
        let mut nodes = nr_objs as u32 / nr_possible;
        if (cpu_count as u32) < (nr_objs as u32 % nr_possible) {
            nodes += 1;
        }
        cpu_count += 1;

        // struct_size(slot, entries, capacity) + obj_size * nodes
        // (lib/objpool.c:104-105).
        // SAFETY: pool fields are stable during init.
        let size = size_of::<bindings::objpool_slot>()
            + unsafe { (*pool).capacity } as usize * size_of::<*mut c_void>()
            // SAFETY: pool fields are stable during init.
            + unsafe { (*pool).obj_size } as usize * nodes as usize;

        let mut slot = core::ptr::null_mut();
        // SAFETY: gfp flags read, mirrors lib/objpool.c:119.
        if (unsafe { (*pool).gfp } & (bindings::GFP_ATOMIC | bindings::GFP_KERNEL))
            != bindings::GFP_ATOMIC
        {
            // SAFETY: helper wraps __vmalloc_node with the caller address
            // (lib/objpool.c:120-121).
            slot = unsafe {
                bindings::objpool_vmalloc_node(
                    size,
                    (*pool).gfp,
                    bindings::objpool_cpu_to_node(i as c_int),
                )
            }
            .cast::<bindings::objpool_slot>();
        }

        if slot.is_null() {
            // SAFETY: helper wraps kmalloc_node (lib/objpool.c:124-125).
            slot = unsafe {
                bindings::objpool_kmalloc_node(
                    size,
                    (*pool).gfp,
                    bindings::objpool_cpu_to_node(i as c_int),
                )
            }
            .cast::<bindings::objpool_slot>();
            if slot.is_null() {
                return ENOMEM.to_errno() as c_int;
            }
        }

        // SAFETY: slot points to at least size bytes; write_bytes is the
        // memset(slot, 0, size) of lib/objpool.c:128.
        unsafe { core::ptr::write_bytes(slot.cast::<u8>(), 0, size) };
        // SAFETY: pool->cpu_slots[i] was zeroed by kzalloc in objpool_init_rs
        // and is written once here (lib/objpool.c:129).
        let cpu_slots = unsafe { (*pool).cpu_slots };
        // SAFETY: i is within the cpu_slots array, single write before
        // publication (lib/objpool.c:129).
        unsafe { cpu_slots.add(i as usize).write(slot) };

        // SAFETY: slot is exclusively owned until publication
        // (lib/objpool.c:132-134).
        let rc = unsafe { init_percpu_slot(pool, slot, nodes as c_int, context, objinit) };
        if rc != 0 {
            return rc;
        }
    }
    0
}

/// objpool_fini_percpu_slots() (lib/objpool.c:141-151): release all percpu
/// slots of the pool.
///
/// # Safety
///
/// `pool` must point to a pool initialized by `objpool_init_rs()`.
unsafe fn fini_percpu_slots(pool: *mut bindings::objpool_head) {
    // SAFETY: mirrors lib/objpool.c:145-146.
    let cpu_slots = unsafe { (*pool).cpu_slots };
    if cpu_slots.is_null() {
        return;
    }

    // SAFETY: the helper returns nr_cpu_ids (lib/objpool.c:148).
    let nr_cpu_ids = unsafe { bindings::objpool_nr_cpu_ids() };
    for i in 0..nr_cpu_ids {
        // SAFETY: kvfree handles NULL and vmalloc/slab pointers alike
        // (lib/objpool.c:149).
        unsafe {
            bindings::kvfree(cpu_slots.add(i as usize).read() as *const c_void);
        }
    }
    // SAFETY: kfree releases the slot pointer array (lib/objpool.c:150).
    unsafe { bindings::kfree(cpu_slots as *const c_void) };
}

/// objpool_init(), C ABI entry point, see include/linux/objpool.h.
///
/// Initialize an object pool and pre-allocate all its objects.
///
/// # Safety
///
/// `pool` must point to caller-owned storage for `struct objpool_head` and
/// must not be used concurrently until this call returns 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn objpool_init_rs(
    pool: *mut bindings::objpool_head,
    nr_objs: c_int,
    object_size: c_int,
    gfp: bindings::gfp_t,
    context: *mut c_void,
    objinit: bindings::objpool_init_obj_cb,
    release: bindings::objpool_fini_cb,
) -> c_int {
    // input parameter checks (lib/objpool.c:161-163)
    if nr_objs <= 0
        || nr_objs as u32 > OBJPOOL_NR_OBJECT_MAX
        || object_size <= 0
        || object_size as u32 > OBJPOOL_OBJECT_SIZE_MAX
    {
        return EINVAL.to_errno() as c_int;
    }

    // align up to unsigned long size (lib/objpool.c:166)
    let object_size = align_up(object_size as usize, size_of::<core::ffi::c_ulong>());
    // roundup_pow_of_two cannot be 0: nr_objs >= 1 at this point
    // (lib/objpool.c:169-171).
    let capacity = roundup_pow_of_two(nr_objs as c_uint);

    // SAFETY: memset(pool, 0, sizeof(struct objpool_head)) (lib/objpool.c:174).
    unsafe { core::ptr::write_bytes(pool.cast::<u8>(), 0, size_of::<bindings::objpool_head>()) };

    // SAFETY: pool is exclusively owned during init (lib/objpool.c:175-180).
    unsafe {
        (*pool).nr_possible_cpus = bindings::objpool_num_possible_cpus() as c_int;
        (*pool).obj_size = object_size as c_int;
        (*pool).capacity = capacity as c_int;
        (*pool).gfp = gfp & !bindings::__GFP_ZERO;
        (*pool).context = context;
        (*pool).release = release;
    }

    // SAFETY: the helper returns nr_cpu_ids (lib/objpool.c:181).
    let slot_size = unsafe { bindings::objpool_nr_cpu_ids() } as usize
        * size_of::<*mut bindings::objpool_slot>();
    // SAFETY: helper wraps kzalloc (lib/objpool.c:182-184).
    let cpu_slots = unsafe { bindings::objpool_kzalloc(slot_size, (*pool).gfp) }
        .cast::<*mut bindings::objpool_slot>();
    if cpu_slots.is_null() {
        return ENOMEM.to_errno() as c_int;
    }
    // SAFETY: single write of the just-allocated field (lib/objpool.c:182).
    unsafe { (*pool).cpu_slots = cpu_slots };

    // SAFETY: mirrors lib/objpool.c:187-191.
    let rc = unsafe { init_percpu_slots(pool, nr_objs, context, objinit) };
    if rc != 0 {
        // SAFETY: cleanup mirrors lib/objpool.c:189.
        unsafe { fini_percpu_slots(pool) };
    } else {
        // SAFETY: mirrors lib/objpool.c:191.
        unsafe { bindings::refcount_set(&raw mut (*pool).ref_, (*pool).nr_objs + 1) };
    }
    rc
}

/// objpool_free(), C ABI entry point, see include/linux/objpool.h.
///
/// Release the whole object pool forcibly.
///
/// # Safety
///
/// `pool` must point to a pool initialized by `objpool_init()` and must not
/// be used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn objpool_free_rs(pool: *mut bindings::objpool_head) {
    // SAFETY: mirrors lib/objpool.c:200-201.
    if unsafe { (*pool).cpu_slots }.is_null() {
        return;
    }

    // SAFETY: mirrors lib/objpool.c:204.
    unsafe { fini_percpu_slots(pool) };

    // SAFETY: the callback contract is the caller's (lib/objpool.c:207-208).
    if let Some(release) = unsafe { (*pool).release } {
        // SAFETY: the release callback contract is the caller's
        // (lib/objpool.c:208).
        unsafe { release(pool, (*pool).context) };
    }
}

/// objpool_drop(), C ABI entry point, see include/linux/objpool.h.
///
/// Discard an object and drop one reference of the pool.
///
/// # Safety
///
/// `obj` must be a pointer previously returned by this pool, or NULL, and
/// `pool` must point to a pool initialized by `objpool_init()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn objpool_drop_rs(
    obj: *mut c_void,
    pool: *mut bindings::objpool_head,
) -> c_int {
    if obj.is_null() || pool.is_null() {
        return EINVAL.to_errno() as c_int;
    }

    // SAFETY: refcount_dec_and_test mirrors lib/objpool.c:218.
    if unsafe { bindings::refcount_dec_and_test(&raw mut (*pool).ref_) } {
        // SAFETY: mirrors lib/objpool.c:219.
        unsafe { objpool_free_rs(pool) };
        return 0;
    }

    // outstanding objects remain (lib/objpool.c:223)
    EAGAIN.to_errno() as c_int
}

/// objpool_fini(), C ABI entry point, see include/linux/objpool.h.
///
/// Drop all remained objects and the extra pool reference.
///
/// # Safety
///
/// `pool` must point to a pool initialized by `objpool_init()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn objpool_fini_rs(pool: *mut bindings::objpool_head) {
    // extra ref for objpool itself (lib/objpool.c:230)
    let mut count: c_uint = 1;

    // SAFETY: helper wraps the header inline objpool_pop(); it returns NULL
    // when the pool is exhausted (lib/objpool.c:233-234).
    while !unsafe { bindings::objpool_pop(pool) }.is_null() {
        count += 1;
    }

    // SAFETY: mirrors lib/objpool.c:236-237; the C int count widens to the
    // unsigned int parameter of refcount_sub_and_test.
    if unsafe { bindings::refcount_sub_and_test(count, &raw mut (*pool).ref_) } {
        // SAFETY: mirrors lib/objpool.c:237.
        unsafe { objpool_free_rs(pool) };
    }
}
