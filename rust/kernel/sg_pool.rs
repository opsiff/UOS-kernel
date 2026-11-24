// SPDX-License-Identifier: GPL-2.0

//! Scatterlist chained allocation pool, counterpart of `lib/sg_pool.c`.
//!
//! Ports the whole runtime of `lib/sg_pool.c`: the pool table, the
//! `subsys_initcall()` pool setup, the `sg_pool_alloc()` /
//! `sg_pool_free()` callbacks and the two exported entry points
//! `sg_alloc_table_chained()` / `sg_free_table_chained()`.  The C ABI and
//! the `EXPORT_SYMBOL_GPL()`s stay in the `lib/sg_pool.c` shell, which
//! forwards to the `_rs` entry points below under `CONFIG_RUST`, so the ten
//! in-tree consumers (rnbd-clt, virtio_blk, nvme fc/rdma/loop, scsi_lib,
//! vhost/scsi, smb smbdirect) and any out-of-tree GPL consumer keep calling
//! the same two exported functions in both configurations.
//!
//! # Why the C file keeps the fallback
//!
//! Both exports are `EXPORT_SYMBOL_GPL` (`lib/sg_pool.c`), which is what
//! `rust/exports.c` emits, so Rust could carry the exports on its own.  What
//! Rust cannot carry is the `CONFIG_RUST=n` build: the declarations in
//! `include/linux/scatterlist.h` are not gated on `RUST`, so a kernel
//! without Rust support still needs the C implementation.
//! `lib/sg_pool.c` therefore keeps the C ABI and the original implementation
//! under `#ifndef CONFIG_RUST`, the two-state shape the other merged lib
//! units use.
//!
//! # Removal path
//!
//! The C implementation can be deleted once the consumers no longer
//! reference it in the `CONFIG_RUST=n` configuration.  Each criterion is
//! rerunnable on the tree:
//!
//! 1. No call sites left: `git grep -nwF -e sg_alloc_table_chained -e
//!    sg_free_table_chained -- '*.c' '*.h'` must show only
//!    `include/linux/scatterlist.h`, `lib/sg_pool.c` and pure comment or
//!    doc mentions.  Current: 12 sg_alloc_table_chained() and 18
//!    sg_free_table_chained() call sites in 8 consumer files.
//! 2. The object is no longer built: `git grep -n 'sg_pool.o' -- lib/Makefile`
//!    must print nothing (currently the `obj-$(CONFIG_SG_POOL)` assignment).
//! 3. The declarations are gone: `git grep -nw -e sg_alloc_table_chained -e
//!    sg_free_table_chained -- '*.h'` must print nothing.
//! 4. The transitional `_rs` names are gone:
//!    `git grep -n '_rs' -- rust/kernel/sg_pool.rs lib/sg_pool.c` must print
//!    nothing.
//! 5. Module ABI: if out-of-tree modules still use the symbols, switch the
//!    functions to `#[export]` before deleting the C file so the GPL-only
//!    export in ksymtab survives the deletion.
//!
//! # Divergence from C
//!
//! The `BUG_ON()`s become `assert!()`s: the kernel panic handler calls
//! `BUG()` like the C macro.  The pool table is hardcoded to the
//! `SG_CHUNK_SIZE == 128` shape ({8, 16, 32, 64, 128}) instead of the C
//! nested `#if` chain, pinned by the `static_assert!()` at the bottom of
//! this file, so a chunk-size change fails the build instead of silently
//! drifting.  The error prints keep the exact C format strings.
//!
//! The pool array lives in `static mut` like `KUNIT_BUS_DEVICE`
//! (rust/kernel/kunit_device.rs): it is written only by the
//! `subsys_initcall()` (single-threaded, before any chained allocation can
//! run) and only read afterwards.

use core::ffi::{c_int, c_uint, c_void};
use core::ptr;

use crate::bindings;
use crate::str::CStr;

/// `SG_MEMPOOL_NR` in the C file: number of pool entries for
/// `SG_CHUNK_SIZE == 128`.
const SG_MEMPOOL_NR: usize = 5;

/// `SG_MEMPOOL_SIZE` in the C file: minimum elements per pool.
const SG_MEMPOOL_SIZE: c_int = 2;

/// `SG_CHUNK_SIZE` from include/linux/scatterlist.h.
const SG_CHUNK_SIZE: c_uint = bindings::SG_CHUNK_SIZE;

/// One entry of the pool table, mirroring `struct sg_pool`.
struct SgPool {
    /// Number of `struct scatterlist` entries per element.
    size: usize,
    /// The slab cache name, `"sgpool-" __stringify(x)` in C.
    name: &'static CStr,
    /// The slab cache, `struct kmem_cache *`.  `void *` here: bindgen has
    /// no complete layout for the type and the helpers pass the pointer
    /// through untouched.
    slab: *mut c_void,
    /// The mempool, `mempool_t *`.  `void *` for the same reason.
    pool: *mut c_void,
}

// The C table is built by nested `#if (SG_CHUNK_SIZE > N)` guards with
// `SG_CHUNK_SIZE` appended last; with the kernel-wide 128 it is SP(8),
// SP(16), SP(32), SP(64), SP(128).  The `static_assert!` below pins
// `SG_CHUNK_SIZE` to 128, so the hardcoded shape cannot drift from the C.
static mut SG_POOLS: [SgPool; SG_MEMPOOL_NR] = [
    SgPool {
        size: 8,
        name: c"sgpool-8",
        slab: ptr::null_mut(),
        pool: ptr::null_mut(),
    },
    SgPool {
        size: 16,
        name: c"sgpool-16",
        slab: ptr::null_mut(),
        pool: ptr::null_mut(),
    },
    SgPool {
        size: 32,
        name: c"sgpool-32",
        slab: ptr::null_mut(),
        pool: ptr::null_mut(),
    },
    SgPool {
        size: 64,
        name: c"sgpool-64",
        slab: ptr::null_mut(),
        pool: ptr::null_mut(),
    },
    SgPool {
        size: 128,
        name: c"sgpool-128",
        slab: ptr::null_mut(),
        pool: ptr::null_mut(),
    },
];

/// `get_count_order()` in include/linux/bitops.h:216-223, restricted to the
/// call sites of this module (`count` is at least 9, never 0).
fn get_count_order(count: c_uint) -> c_int {
    if count == 0 {
        return -1;
    }

    // The order of the smallest power of two >= count: bit length of count-1.
    (c_uint::BITS - (count - 1).leading_zeros()) as c_int
}

/// `sg_pool_index()` in the C file: map a nents count to its pool.
fn sg_pool_index(nents: u16) -> c_uint {
    // `BUG_ON(nents > SG_CHUNK_SIZE)` in C.
    assert!(nents as c_uint <= SG_CHUNK_SIZE);

    if nents <= 8 {
        0
    } else {
        (get_count_order(nents as c_uint) - 3) as c_uint
    }
}

/// Return the `struct sg_pool *` for `nents`, the C
/// `sg_pools + sg_pool_index(nents)`.
///
/// # Safety
///
/// `nents` must satisfy the contract of `sg_pool_index()`.
unsafe fn pool_of(nents: u16) -> *mut SgPool {
    let index = sg_pool_index(nents) as usize;

    // SAFETY: `index` is in range by the `sg_pool_index()` assert, and
    // `SG_POOLS` outlives every call (written once at init).  The raw
    // pointer keeps the access free of a direct `static mut` reference.
    unsafe { ptr::addr_of_mut!(SG_POOLS).cast::<SgPool>().add(index) }
}

/// `sg_pool_free()` in the C file: return one element to its pool.
///
/// # Safety
///
/// `sgl` must point at an element previously returned by
/// `sg_pool_alloc_fn()` for the same `nents`, as `mempool_free()`
/// requires.
unsafe fn sg_pool_free(sgl: *mut bindings::scatterlist, nents: c_uint) {
    // SAFETY: `nents` came from `__sg_free_table()`, which always passes a
    // chunk size not larger than `SG_CHUNK_SIZE`; `sgl` is the element the
    // caller contract guarantees.
    let sgp = unsafe { pool_of(nents as u16) };

    // SAFETY: the C `sg_pool_free()` passes the same pointers to
    // `mempool_free()`; the helper forwards them unchanged.
    unsafe { bindings::sg_mempool_free(sgl.cast::<c_void>(), (*sgp).pool) }
}

/// `sg_pool_alloc()` in the C file: take one element from its pool.
///
/// # Safety
///
/// `gfp_mask` must be a valid GFP flag combination, as `mempool_alloc()`
/// requires.
unsafe fn sg_pool_alloc(nents: c_uint, gfp_mask: bindings::gfp_t) -> *mut bindings::scatterlist {
    // SAFETY: `nents` came from `__sg_alloc_table()`, which always passes a
    // chunk size not larger than `SG_CHUNK_SIZE`.
    let sgp = unsafe { pool_of(nents as u16) };

    // SAFETY: the C `sg_pool_alloc()` passes the same pointers to
    // `mempool_alloc()`; the helper forwards them unchanged.
    unsafe { bindings::sg_mempool_alloc((*sgp).pool, gfp_mask) }.cast()
}

/// `sg_pool_free` as the `sg_free_fn *` callback of `__sg_free_table()`.
///
/// # Safety
///
/// Same contract as `sg_pool_free()`.
unsafe extern "C" fn sg_pool_free_fn(sgl: *mut bindings::scatterlist, nents: c_uint) {
    // SAFETY: forwarded to `sg_pool_free()`, whose contract this function
    // inherits.
    unsafe { sg_pool_free(sgl, nents) }
}

/// `sg_pool_alloc` as the `sg_alloc_fn *` callback of
/// `__sg_alloc_table()`.
///
/// # Safety
///
/// Same contract as `sg_pool_alloc()`.
unsafe extern "C" fn sg_pool_alloc_fn(
    nents: c_uint,
    gfp_mask: bindings::gfp_t,
) -> *mut bindings::scatterlist {
    // SAFETY: forwarded to `sg_pool_alloc()`, whose contract this function
    // inherits.
    unsafe { sg_pool_alloc(nents, gfp_mask) }
}

/// `sg_free_table_chained()` in the C file, the `_rs` entry point the C
/// shell forwards to under `CONFIG_RUST`.
///
/// # Safety
///
/// `table` must point at an `sg_table` previously set up by
/// `sg_alloc_table_chained_rs()`, with the same `nents_first_chunk`
/// argument, exactly as C's `sg_free_table_chained()` requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sg_free_table_chained_rs(
    table: *mut bindings::sg_table,
    nents_first_chunk: c_uint,
) {
    // SAFETY: the caller contract guarantees a valid, initialized table.
    if unsafe { (*table).orig_nents } <= nents_first_chunk {
        return;
    }

    let mut nfc = nents_first_chunk;
    if nfc == 1 {
        nfc = 0;
    }

    // SAFETY: `table` and its `sgl` are valid per the caller contract;
    // `nfc` and `orig_nents` mirror the C call, and `sg_pool_free_fn`
    // matches the `sg_free_fn *` signature.
    unsafe {
        bindings::__sg_free_table(
            table,
            SG_CHUNK_SIZE,
            nfc,
            Some(sg_pool_free_fn),
            (*table).orig_nents,
        );
    }
}

/// `sg_alloc_table_chained()` in the C file, the `_rs` entry point the C
/// shell forwards to under `CONFIG_RUST`.
///
/// # Safety
///
/// `table` must point at writable `sg_table` storage; `first_chunk`, when
/// non-NULL, must point at `nents_first_chunk` `struct scatterlist`s, as
/// C's `sg_alloc_table_chained()` requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sg_alloc_table_chained_rs(
    table: *mut bindings::sg_table,
    nents: c_int,
    first_chunk: *mut bindings::scatterlist,
    nents_first_chunk: c_uint,
) -> c_int {
    // `BUG_ON(!nents)` in C.
    assert!(nents != 0);

    // SAFETY: the caller contract guarantees a valid, writable table.
    unsafe {
        if !first_chunk.is_null() && nents_first_chunk != 0 {
            if nents as c_uint <= nents_first_chunk {
                (*table).nents = nents as c_uint;
                (*table).orig_nents = nents as c_uint;
                bindings::sg_init_table((*table).sgl, nents as c_uint);
                return 0;
            }
        }
    }

    // `/* User supposes that the 1st SGL includes real entry */` in C.
    let mut first = first_chunk;
    let mut nfc = nents_first_chunk;
    if nents_first_chunk <= 1 {
        first = ptr::null_mut();
        nfc = 0;
    }

    // SAFETY: same contract as C's `__sg_alloc_table()` call in
    // `sg_alloc_table_chained()`; `sg_pool_alloc_fn` matches the
    // `sg_alloc_fn *` signature.
    let ret = unsafe {
        bindings::__sg_alloc_table(
            table,
            nents as c_uint,
            SG_CHUNK_SIZE,
            first,
            nfc,
            bindings::GFP_ATOMIC,
            Some(sg_pool_alloc_fn),
        )
    };
    // `if (unlikely(ret)) sg_free_table_chained(table, nents_first_chunk);`
    // in C.  The C parameter variable itself was rewritten by the `<= 1`
    // block above, so the unwind sees `nfc` (0 for the first_chunk-less
    // case), not the original argument.
    if ret != 0 {
        // SAFETY: `table` was left half-built by `__sg_alloc_table()`, the
        // state C's `sg_free_table_chained()` is built to unwind.
        unsafe { sg_free_table_chained_rs(table, nfc) };
    }
    ret
}

/// Destroy every pool, the C `cleanup_sdb:` loop of `sg_pool_init()`.
///
/// # Safety
///
/// `pools` must be the `SG_POOLS` array, called only from the init path
/// while nothing else can touch it.
unsafe fn destroy_pools(pools: &mut [SgPool; SG_MEMPOOL_NR]) {
    for sgp in pools.iter_mut() {
        // SAFETY: both helpers forward to `mempool_destroy()` and
        // `kmem_cache_destroy()`, which return immediately on NULL, matching
        // the C cleanup loop's unconditional calls.  Pool before slab, the C
        // order (the mempool may return elements to the slab).
        unsafe {
            bindings::sg_mempool_destroy(sgp.pool);
            bindings::sg_kmem_cache_destroy(sgp.slab);
        }
    }
}

/// `sg_pool_init()` in the C file, the `_rs` body the C shell's
/// `subsys_initcall()` forwards to under `CONFIG_RUST`.
///
/// Lives in `.init.text` like the C `__init` function: it runs at most
/// once per boot from the level-4 initcall.  `#[no_mangle]` because the C
/// forwarder references it by its unmangled name; the name is denylisted in
/// `rust_exports` since it is never a module consumer symbol.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".init.text")]
extern "C" fn sg_pool_init_rs() -> c_int {
    // SAFETY: `SG_POOLS` is only written here, once, from the
    // `subsys_initcall()` forwarded by the C shell (single-threaded at boot,
    // before any chained allocation can run), and is only read afterwards.
    // The raw pointer avoids a direct `static mut` reference.
    let pools: &mut [SgPool; SG_MEMPOOL_NR] = unsafe { &mut *ptr::addr_of_mut!(SG_POOLS) };

    for sgp in pools.iter_mut() {
        // `int size = sgp->size * sizeof(struct scatterlist);` in C.
        let size = sgp.size * core::mem::size_of::<bindings::scatterlist>();

        // SAFETY: `sgp.name` is a NUL-terminated `'static` literal; the
        // helper forwards to `kmem_cache_create(name, size, 0,
        // SLAB_HWCACHE_ALIGN, NULL)`, the exact C call.
        sgp.slab = unsafe {
            bindings::sg_kmem_cache_create(
                sgp.name.as_ptr().cast(),
                size as c_uint,
                0,
                bindings::SLAB_HWCACHE_ALIGN,
            )
        };
        if sgp.slab.is_null() {
            crate::pr_err!("SG_POOL: can't init sg slab {}\n", sgp.name);
            // SAFETY: `pools` is the array itself, still owned by this init
            // path.
            unsafe { destroy_pools(pools) };
            // `ENOMEM.to_errno()` already carries the negative errno the C
            // `return -ENOMEM` spells: `declare_err!` stores the value
            // negated (rust/kernel/error.rs:28-30).
            return crate::error::code::ENOMEM.to_errno() as c_int;
        }

        // SAFETY: `sgp.slab` is the non-NULL cache created above; the helper
        // forwards to `mempool_create_slab_pool(SG_MEMPOOL_SIZE, slab)`, the
        // exact C call.
        sgp.pool = unsafe { bindings::sg_mempool_create_slab_pool(SG_MEMPOOL_SIZE, sgp.slab) };
        if sgp.pool.is_null() {
            crate::pr_err!("SG_POOL: can't init sg mempool {}\n", sgp.name);
            // SAFETY: as above.
            unsafe { destroy_pools(pools) };
            return crate::error::code::ENOMEM.to_errno() as c_int;
        }
    }

    0
}

// Pin the hardcoded pool table to the C preprocessor shape: with any other
// chunk size the nested `#if` chain of lib/sg_pool.c builds a different
// table, so fail the build instead of drifting silently.
crate::static_assert!(bindings::SG_CHUNK_SIZE == 128);
