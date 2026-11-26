// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the in-memory B+Tree, the C ABI facade for
//! `lib/btree.c`.
//!
//! `lib/btree.c` cannot call the Rust API directly: it goes through these
//! `extern "C"` symbols, and it keeps doing so, because the C file carries
//! the `EXPORT_SYMBOL_GPL()`s.  With `CONFIG_RUST=n` the original C
//! implementation in `lib/btree.c` is used instead, so a kernel without
//! Rust support still links.
//!
//! The entry points mirror `btree_alloc()`, `btree_free()`,
//! `btree_init_mempool()`, `btree_init()`, `btree_destroy()`,
//! `btree_lookup()`, `btree_insert()`, `btree_update()`,
//! `btree_remove()`, `btree_merge()`, `btree_last()`,
//! `btree_get_prev()`, `btree_visitor()`, `btree_grim_visitor()` and
//! the four `visitor*()` trampolines of `lib/btree.c`, plus the three
//! exported geometry objects `btree_geo32`, `btree_geo64` and
//! `btree_geo128` and the module init/exit pair.
//!
//! The `struct btree_head` layout comes from bindgen
//! (`include/linux/btree.h`): the SCSI qla2xxx caller embeds
//! `struct btree_head32` (a `struct btree_head` member wrapped by
//! `include/linux/btree-type.h`) in its own driver structures, so the two
//! sides cannot disagree on layout.  `struct btree_geo` is opaque to every
//! C caller (`include/linux/btree.h` only forward-declares it), so the
//! three geometry objects live here as a private `#[repr(C)]` shape with
//! the same `{keylen, no_pairs, no_longs}` fields as the C definition, and
//! the node memory is raw `unsigned long` storage exactly like the C code:
//! `[key1..keyN][val1..valN]` per node, lowest values on the right side of
//! the node as the C implementation documents.
//!
//! The slab/mempool plumbing goes through `rust/helpers/btree.c` the way
//! `rust/helpers/sg_pool.c` does: the macro-based `kmem_cache_*()` /
//! `mempool_*()` API is wrapped with `void *` pass-through so this file
//! never touches the `struct kmem_cache` / `mempool_t` layouts, and the
//! `btree_node` slab itself lives in this file behind the C
//! `module_init()` forward (the sg_pool shape, since the `kernel` crate
//! has no initcall surface).

use core::ffi::{c_int, c_void};
use core::mem::size_of;

use crate::bindings;

/// `#define NODESIZE MAX(L1_CACHE_BYTES, 128)` in `lib/btree.c`.
const NODESIZE: usize = if bindings::L1_CACHE_BYTES > 128 {
    bindings::L1_CACHE_BYTES
} else {
    128
};

/// `#define LONG_PER_U64 (64 / BITS_PER_LONG)` in `lib/btree.c`.
const LONG_PER_U64: usize = 64 / bindings::BITS_PER_LONG;

/// `#define MAX_KEYLEN (2 * LONG_PER_U64)` in `lib/btree.c`.
const MAX_KEYLEN: usize = 2 * LONG_PER_U64;

/// `#define ENOMEM` as the C errno constant (include/uapi/asm-generic);
/// the callers return `-ENOMEM` like the C file.
const ENOMEM: c_int = 12;

/// `#define ENOENT` as the C errno constant (include/uapi/asm-generic);
/// the callers return `-ENOENT` like the C file.
const ENOENT: c_int = 2;

/// `struct btree_geo` in `lib/btree.c` (opaque to every C caller).
#[repr(C)]
pub struct Geo {
    keylen: c_int,
    no_pairs: c_int,
    no_longs: c_int,
}

/// `struct btree_geo btree_geo32` in `lib/btree.c`: one long per key.
#[unsafe(no_mangle)]
pub static btree_geo32: Geo = Geo {
    keylen: 1,
    no_pairs: (NODESIZE / size_of::<usize>() / 2) as c_int,
    no_longs: (NODESIZE / size_of::<usize>() / 2) as c_int,
};

/// `struct btree_geo btree_geo64` in `lib/btree.c`: 64-bit keys.
#[unsafe(no_mangle)]
pub static btree_geo64: Geo = Geo {
    keylen: LONG_PER_U64 as c_int,
    no_pairs: (NODESIZE / size_of::<usize>() / (1 + LONG_PER_U64)) as c_int,
    no_longs: (LONG_PER_U64 * (NODESIZE / size_of::<usize>() / (1 + LONG_PER_U64))) as c_int,
};

/// `struct btree_geo btree_geo128` in `lib/btree.c`: 2 * 64-bit keys.
#[unsafe(no_mangle)]
pub static btree_geo128: Geo = Geo {
    keylen: (2 * LONG_PER_U64) as c_int,
    no_pairs: (NODESIZE / size_of::<usize>() / (1 + 2 * LONG_PER_U64)) as c_int,
    no_longs: (2 * LONG_PER_U64 * (NODESIZE / size_of::<usize>() / (1 + 2 * LONG_PER_U64)))
        as c_int,
};

/// The `btree_node` slab cache, created by the C `module_init()` forward.
static mut BTREE_CACHEP: *mut c_void = core::ptr::null_mut();

/// `longcmp()` in `lib/btree.c`: compare two key arrays lexicographically.
fn longcmp(l1: *const usize, l2: *const usize, n: usize) -> c_int {
    for i in 0..n {
        // SAFETY: the callers pass two arrays of at least `n` longs.
        let (a, b) = unsafe { (*l1.add(i), *l2.add(i)) };
        if a < b {
            return -1;
        }
        if a > b {
            return 1;
        }
    }
    0
}

/// `longcpy()` in `lib/btree.c`: copy `n` longs from `src` to `dest`.
///
/// # Safety
///
/// `dest` and `src` must point at arrays of at least `n` longs.
unsafe fn longcpy(dest: *mut usize, src: *const usize, n: usize) -> *mut usize {
    for i in 0..n {
        // SAFETY: the caller guarantees both arrays have `n` longs.
        unsafe { *dest.add(i) = *src.add(i) };
    }
    dest
}

/// `longset()` in `lib/btree.c`: fill `n` longs of `s` with `c`.
///
/// # Safety
///
/// `s` must point at an array of at least `n` longs.
unsafe fn longset(s: *mut usize, c: usize, n: usize) -> *mut usize {
    for i in 0..n {
        // SAFETY: the caller guarantees the array has `n` longs.
        unsafe { *s.add(i) = c };
    }
    s
}

/// `dec_key()` in `lib/btree.c`: decrement the key like an integer.
///
/// # Safety
///
/// `key` must point at an array of at least `geo->keylen` longs.
unsafe fn dec_key(geo: *const Geo, key: *mut usize) {
    let keylen = unsafe { (*geo).keylen } as usize;
    for i in (0..keylen).rev() {
        // SAFETY: `i` stays below `keylen` by the loop bounds.
        let val = unsafe { *key.add(i) };
        unsafe { *key.add(i) = val.wrapping_sub(1) };
        if val != 0 {
            break;
        }
    }
}

/// `&node[n * geo->keylen]` in `lib/btree.c`: the key slot of pair `n`.
///
/// # Safety
///
/// `node` must point at a live node and `n` must index a pair slot; this
/// is pure pointer arithmetic, the dereference is the caller's job.
fn bkey(geo: *const Geo, node: *mut usize, n: c_int) -> *mut usize {
    // SAFETY: `offset` keeps the signed `int` arithmetic of the C
    // expression; the result only becomes a real address when the caller
    // dereferences it.
    unsafe { node.offset(n as isize * (*geo).keylen as isize) }
}

/// `(void *)node[geo->no_longs + n]` in `lib/btree.c`: the value of pair
/// `n`.
///
/// # Safety
///
/// `node` must point at a live node and index `no_longs + n` must be a
/// slot the btree writes a value pointer into.
unsafe fn bval(geo: *const Geo, node: *mut usize, n: c_int) -> *mut c_void {
    // SAFETY: the caller guarantees the slot and its value-pointer contents.
    unsafe { (*node.add((*geo).no_longs as usize + n as usize)) as *mut c_void }
}

/// `setkey()` in `lib/btree.c`: write `key` into pair `n`.
///
/// # Safety
///
/// Same contract as `bkey` and `longcpy`.
unsafe fn setkey(geo: *const Geo, node: *mut usize, n: c_int, key: *const usize) {
    // SAFETY: forwarded to `longcpy` under the same contract.
    unsafe { longcpy(bkey(geo, node, n), key, (*geo).keylen as usize) };
}

/// `setval()` in `lib/btree.c`: write `val` into pair `n`.
///
/// # Safety
///
/// Same contract as `bval`.
unsafe fn setval(geo: *const Geo, node: *mut usize, n: c_int, val: *mut c_void) {
    // SAFETY: the caller guarantees the value slot of pair `n`.
    unsafe { *node.add((*geo).no_longs as usize + n as usize) = val as usize };
}

/// `clearpair()` in `lib/btree.c`: zero key and value of pair `n`.
///
/// # Safety
///
/// Same contract as `bkey` and `bval`.
unsafe fn clearpair(geo: *const Geo, node: *mut usize, n: c_int) {
    // SAFETY: the caller guarantees the pair `n` slots.
    unsafe {
        longset(bkey(geo, node, n), 0, (*geo).keylen as usize);
        *node.add((*geo).no_longs as usize + n as usize) = 0;
    }
}

/// `__btree_init()` in `lib/btree.c`: reset the head bookkeeping.
///
/// # Safety
///
/// `head` must point at a live `btree_head` the caller owns.
unsafe fn btree_init_head(head: *mut bindings::btree_head) {
    // SAFETY: the caller guarantees the head is live and owned.
    unsafe {
        (*head).node = core::ptr::null_mut();
        (*head).height = 0;
    }
}

/// `btree_init_mempool()` in `lib/btree.c`: initialize a head with a
/// caller-owned mempool.
///
/// # Safety
///
/// Same as the C function: `head` must be a valid, uninitialized
/// `btree_head` and `mempool` must stay alive as long as the head is
/// used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_init_mempool_rs(
    head: *mut bindings::btree_head,
    mempool: *mut bindings::mempool,
) {
    // SAFETY: the C contract of `btree_init_mempool`.
    unsafe {
        btree_init_head(head);
        (*head).mempool = mempool;
    }
}

/// `btree_alloc()` in `lib/btree.c`: the mempool allocation callback.
///
/// # Safety
///
/// Same as the C function: only called through a mempool created by
/// `btree_init()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_alloc_rs(
    gfp_mask: bindings::gfp_t,
    _pool_data: *mut c_void,
) -> *mut c_void {
    // SAFETY: `BTREE_CACHEP` is created by `btree_module_init_rs()`
    // before any btree mempool can exist; `gfp_mask` is forwarded as-is.
    unsafe {
        let cachep = core::ptr::addr_of!(BTREE_CACHEP);
        bindings::btree_kmem_cache_alloc(*cachep, gfp_mask)
    }
}

/// `btree_free()` in `lib/btree.c`: the mempool free callback.
///
/// # Safety
///
/// Same as the C function: `element` was returned by `btree_alloc()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_free_rs(element: *mut c_void, _pool_data: *mut c_void) {
    // SAFETY: the element came from the same `btree_node` cache.
    unsafe {
        let cachep = core::ptr::addr_of!(BTREE_CACHEP);
        bindings::btree_kmem_cache_free(*cachep, element);
    }
}

/// `btree_node_alloc()` in `lib/btree.c`: allocate and zero a NODESIZE
/// node.
///
/// # Safety
///
/// `head` must point at an initialized head whose mempool is alive; `gfp`
/// must be a valid flag set for `mempool_alloc()`.
unsafe fn btree_node_alloc(head: *mut bindings::btree_head, gfp: bindings::gfp_t) -> *mut usize {
    // SAFETY: the caller guarantees the head and its mempool are alive.
    let node =
        unsafe { bindings::btree_mempool_alloc((*head).mempool.cast(), gfp) }.cast::<usize>();
    if !node.is_null() {
        // SAFETY: `mempool_alloc()` handed out a live NODESIZE-sized node;
        // `write_bytes` counts `u8` elements, matching the C `memset` byte
        // count.
        unsafe { core::ptr::write_bytes(node.cast::<u8>(), 0, NODESIZE) };
    }
    node
}

/// `btree_init()` in `lib/btree.c`: initialize a head with a private
/// mempool.
///
/// Returns zero on success or `-ENOMEM` when the mempool cannot be
/// created.
///
/// # Safety
///
/// Same as the C function: `head` must be a valid, uninitialized
/// `btree_head`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_init_rs(head: *mut bindings::btree_head) -> c_int {
    // SAFETY: the C contract of `btree_init`.
    unsafe { btree_init_head(head) };
    // SAFETY: `btree_alloc_rs` and `btree_free_rs` match
    // `mempool_alloc_t` / `mempool_free_t`; their cache is up by module
    // init time.
    let mempool = unsafe {
        bindings::btree_mempool_create(
            0,
            Some(btree_alloc_rs),
            Some(btree_free_rs),
            core::ptr::null_mut(),
        )
    };
    if mempool.is_null() {
        return -ENOMEM;
    }
    // SAFETY: `head` is a live `btree_head` and `mempool` is the pool
    // just created for it.
    unsafe { (*head).mempool = mempool.cast() };
    0
}

/// `btree_destroy()` in `lib/btree.c`: free the root node and the
/// mempool.
///
/// # Safety
///
/// Same as the C function: `head` was initialized with `btree_init()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_destroy_rs(head: *mut bindings::btree_head) {
    // SAFETY: the C contract of `btree_destroy`.
    unsafe {
        bindings::btree_mempool_free((*head).node.cast(), (*head).mempool.cast());
        bindings::btree_mempool_destroy((*head).mempool.cast());
        (*head).mempool = core::ptr::null_mut();
    }
}

/// `btree_last()` in `lib/btree.c`: the last (rightmost) entry.
///
/// Returns the last entry and writes its key into `key`, or `NULL` for
/// an empty tree (leaving `key` unchanged).
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree, `geo` is one of
/// the three geometry objects, and `key` has room for `geo->keylen`
/// longs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_last_rs(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *mut usize,
) -> *mut c_void {
    // SAFETY: the C contract of `btree_last`.
    unsafe { btree_last(head, geo, key) }
}

/// `keycmp()` in `lib/btree.c`: compare the key of pair `pos` against
/// `key`.
///
/// # Safety
///
/// Same contract as `bkey` and `longcmp`.
fn keycmp(geo: *const Geo, node: *mut usize, pos: c_int, key: *const usize) -> c_int {
    longcmp(bkey(geo, node, pos), key, unsafe { (*geo).keylen } as usize)
}

/// `keyzero()` in `lib/btree.c`: whether `key` is all zero.
///
/// # Safety
///
/// `key` must point at an array of at least `geo->keylen` longs.
unsafe fn keyzero(geo: *const Geo, key: *const usize) -> c_int {
    for i in 0..unsafe { (*geo).keylen } as usize {
        // SAFETY: `i` stays below `keylen` by the loop bounds.
        if unsafe { *key.add(i) } != 0 {
            return 0;
        }
    }
    1
}

/// `btree_lookup_node()` in `lib/btree.c`: descend to the leaf holding
/// `key`.
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree and `key` has room
/// for `geo->keylen` longs.
unsafe fn btree_lookup_node(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *mut usize,
) -> *mut usize {
    // SAFETY: the caller guarantees the tree and the key buffer.
    unsafe {
        let height = (*head).height;
        let mut node = (*head).node;

        if height == 0 {
            return core::ptr::null_mut();
        }

        for _ in 1..height {
            let mut i = 0;
            while i < (*geo).no_pairs {
                if keycmp(geo, node, i, key) <= 0 {
                    break;
                }
                i += 1;
            }
            if i == (*geo).no_pairs {
                return core::ptr::null_mut();
            }
            node = bval(geo, node, i).cast::<usize>();
            if node.is_null() {
                return core::ptr::null_mut();
            }
        }
        node
    }
}

/// `btree_lookup()` in `lib/btree.c`: the value for `key`, or `NULL`.
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree, `geo` is one of
/// the three geometry objects, and `key` has room for `geo->keylen`
/// longs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_lookup_rs(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *mut usize,
) -> *mut c_void {
    // SAFETY: the C contract of `btree_lookup`.
    unsafe {
        let node = btree_lookup_node(head, geo, key);
        if node.is_null() {
            return core::ptr::null_mut();
        }

        let mut i = 0;
        while i < (*geo).no_pairs {
            if keycmp(geo, node, i, key) == 0 {
                return bval(geo, node, i);
            }
            i += 1;
        }
        core::ptr::null_mut()
    }
}

/// `btree_update()` in `lib/btree.c`: change the value of `key`.
///
/// Returns zero on success or `-ENOENT` when the key is not in the tree.
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree, `geo` is one of
/// the three geometry objects, `key` has room for `geo->keylen` longs,
/// and `val` is non-NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_update_rs(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *mut usize,
    val: *mut c_void,
) -> c_int {
    // SAFETY: the C contract of `btree_update`.
    unsafe {
        let node = btree_lookup_node(head, geo, key);
        if node.is_null() {
            return -ENOENT;
        }

        let mut i = 0;
        while i < (*geo).no_pairs {
            if keycmp(geo, node, i, key) == 0 {
                setval(geo, node, i, val);
                return 0;
            }
            i += 1;
        }
        -ENOENT
    }
}

/// `btree_get_prev()` in `lib/btree.c`: the entry right before `__key`.
///
/// Writes the found key into `__key` and returns its value, or `NULL`
/// when no entry with a smaller key exists.
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree, `geo` is one of
/// the three geometry objects, and `__key` has room for `geo->keylen`
/// longs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_get_prev_rs(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key_out: *mut usize,
) -> *mut c_void {
    // SAFETY: the C contract of `btree_get_prev`.
    unsafe {
        if keyzero(geo, key_out) != 0 {
            return core::ptr::null_mut();
        }

        if (*head).height == 0 {
            return core::ptr::null_mut();
        }

        let mut key = [0 as usize; MAX_KEYLEN];
        longcpy(key.as_mut_ptr(), key_out, (*geo).keylen as usize);

        let mut retry_key: *mut usize = core::ptr::null_mut();
        'retry: loop {
            dec_key(geo, key.as_mut_ptr());

            let mut node = (*head).node;
            let mut descended = true;
            for _ in 1..(*head).height {
                let mut i = 0;
                while i < (*geo).no_pairs {
                    if keycmp(geo, node, i, key.as_mut_ptr()) <= 0 {
                        break;
                    }
                    i += 1;
                }
                if i == (*geo).no_pairs {
                    descended = false;
                    break;
                }
                let oldnode = node;
                node = bval(geo, node, i).cast::<usize>();
                if node.is_null() {
                    descended = false;
                    break;
                }
                retry_key = bkey(geo, oldnode, i);
            }

            if descended && !node.is_null() {
                let mut i = 0;
                while i < (*geo).no_pairs {
                    if keycmp(geo, node, i, key.as_mut_ptr()) <= 0 {
                        if !bval(geo, node, i).is_null() {
                            longcpy(key_out, bkey(geo, node, i), (*geo).keylen as usize);
                            return bval(geo, node, i);
                        } else {
                            break;
                        }
                    }
                    i += 1;
                }
            }

            // miss: retry with the key of the last parent we descended
            // through, the C `retry_key` logic.
            if !retry_key.is_null() {
                longcpy(key.as_mut_ptr(), retry_key, (*geo).keylen as usize);
                retry_key = core::ptr::null_mut();
                continue 'retry;
            }
            return core::ptr::null_mut();
        }
    }
}

/// `getpos()` in `lib/btree.c`: the first pair whose key is not larger
/// than `key`.
///
/// # Safety
///
/// Same contract as `keycmp`.
unsafe fn getpos(geo: *const Geo, node: *mut usize, key: *const usize) -> c_int {
    let mut i = 0;
    while i < unsafe { (*geo).no_pairs } {
        if keycmp(geo, node, i, key) <= 0 {
            break;
        }
        i += 1;
    }
    i
}

/// `getfill()` in `lib/btree.c`: the first empty value slot at or after
/// `start`.
///
/// # Safety
///
/// Same contract as `bval`.
unsafe fn getfill(geo: *const Geo, node: *mut usize, start: c_int) -> c_int {
    let mut i = start;
    while i < unsafe { (*geo).no_pairs } {
        // SAFETY: `i` stays below `no_pairs` by the loop bounds.
        if unsafe { bval(geo, node, i) }.is_null() {
            break;
        }
        i += 1;
    }
    i
}

/// `find_level()` in `lib/btree.c`: descend to the node at `level`
/// covering `key`.
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree with `level` within
/// its height, and `key` has room for `geo->keylen` longs.
unsafe fn find_level(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *const usize,
    level: c_int,
) -> *mut usize {
    // SAFETY: the caller guarantees the tree and the key buffer.
    unsafe {
        let mut node = (*head).node;
        let mut height = (*head).height;

        while height > level {
            let mut i = 0;
            while i < (*geo).no_pairs {
                if keycmp(geo, node, i, key) <= 0 {
                    break;
                }
                i += 1;
            }

            if (i == (*geo).no_pairs) || bval(geo, node, i).is_null() {
                // right-most key is too large, update it
                i -= 1;
                setkey(geo, node, i, key);
            }

            // Mirrors the C `BUG_ON(i < 0)`: the only way `i` can be
            // negative here is a corrupted tree.
            if i < 0 {
                // SAFETY: FFI call.
                bindings::BUG();
            }
            node = bval(geo, node, i).cast::<usize>();
            height -= 1;
        }

        // Mirrors the C `BUG_ON(!node)`.
        if node.is_null() {
            // SAFETY: FFI call.
            bindings::BUG();
        }
        node
    }
}

/// `btree_grow()` in `lib/btree.c`: add a root level above the tree.
///
/// Returns zero on success or `-ENOMEM` when the node allocation fails.
///
/// # Safety
///
/// Same contract as `btree_node_alloc` and `setkey`.
unsafe fn btree_grow(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    gfp: bindings::gfp_t,
) -> c_int {
    // SAFETY: the caller guarantees the tree and a valid `gfp`.
    unsafe {
        let node = btree_node_alloc(head, gfp);
        if node.is_null() {
            return -ENOMEM;
        }
        if !(*head).node.is_null() {
            let fill = getfill(geo, (*head).node, 0);
            setkey(geo, node, 0, bkey(geo, (*head).node, fill - 1));
            setval(geo, node, 0, (*head).node.cast::<c_void>());
        }
        (*head).node = node;
        (*head).height += 1;
        0
    }
}

/// `btree_shrink()` in `lib/btree.c`: drop the root level.
///
/// # Safety
///
/// Same contract as `bval` and `mempool_free`.
unsafe fn btree_shrink(head: *mut bindings::btree_head, geo: *mut Geo) {
    // SAFETY: the caller guarantees the tree.
    unsafe {
        if (*head).height <= 1 {
            return;
        }

        let node = (*head).node;
        let fill = getfill(geo, node, 0);

        // Mirrors the C `BUG_ON(fill > 1)`.
        if fill > 1 {
            // SAFETY: FFI call.
            bindings::BUG();
        }
        (*head).node = bval(geo, node, 0).cast::<usize>();
        (*head).height -= 1;
        bindings::btree_mempool_free(node.cast(), (*head).mempool.cast());
    }
}

/// `btree_insert_level()` in `lib/btree.c`: insert `val` under `key`
/// at `level`.
///
/// Returns zero on success or a negative error code.
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree, `val` is non-NULL,
/// `key` has room for `geo->keylen` longs, and `gfp` is valid for
/// `mempool_alloc()`.
unsafe fn btree_insert_level(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *mut usize,
    val: *mut c_void,
    level: c_int,
    gfp: bindings::gfp_t,
) -> c_int {
    // SAFETY: the C contract of `btree_insert`.
    unsafe {
        // Mirrors the C `BUG_ON(!val)`.
        if val.is_null() {
            // SAFETY: FFI call.
            bindings::BUG();
        }
        if (*head).height < level {
            let err = btree_grow(head, geo, gfp);
            if err != 0 {
                return err;
            }
        }

        loop {
            let node = find_level(head, geo, key, level);
            let pos = getpos(geo, node, key);
            let fill = getfill(geo, node, pos);

            // two identical keys are not allowed
            if pos < fill && keycmp(geo, node, pos, key) == 0 {
                // SAFETY: FFI call.
                bindings::BUG();
            }

            if fill == (*geo).no_pairs {
                // need to split node
                let new = btree_node_alloc(head, gfp);
                if new.is_null() {
                    return -ENOMEM;
                }
                let err = btree_insert_level(
                    head,
                    geo,
                    bkey(geo, node, fill / 2 - 1),
                    new.cast::<c_void>(),
                    level + 1,
                    gfp,
                );
                if err != 0 {
                    bindings::btree_mempool_free(new.cast(), (*head).mempool.cast());
                    return err;
                }
                let mut i = 0;
                while i < fill / 2 {
                    setkey(geo, new, i, bkey(geo, node, i));
                    setval(geo, new, i, bval(geo, node, i));
                    setkey(geo, node, i, bkey(geo, node, i + fill / 2));
                    setval(geo, node, i, bval(geo, node, i + fill / 2));
                    clearpair(geo, node, i + fill / 2);
                    i += 1;
                }
                if fill & 1 != 0 {
                    setkey(geo, node, i, bkey(geo, node, fill - 1));
                    setval(geo, node, i, bval(geo, node, fill - 1));
                    clearpair(geo, node, fill - 1);
                }
                continue;
            }

            // Mirrors the C `BUG_ON(fill >= geo->no_pairs)`.
            if fill >= (*geo).no_pairs {
                // SAFETY: FFI call.
                bindings::BUG();
            }

            // shift and insert
            let mut i = fill;
            while i > pos {
                setkey(geo, node, i, bkey(geo, node, i - 1));
                setval(geo, node, i, bval(geo, node, i - 1));
                i -= 1;
            }
            setkey(geo, node, pos, key);
            setval(geo, node, pos, val);

            return 0;
        }
    }
}

/// `btree_insert()` in `lib/btree.c`: insert `val` under `key`.
///
/// Returns zero on success or a negative error code (may fail due to memory
/// pressure).
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree, `geo` is one of
/// the three geometry objects, `key` has room for `geo->keylen` longs,
/// `val` is non-NULL (storing NULL values is illegal), and `gfp` is a
/// valid flag set for node allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_insert_rs(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *mut usize,
    val: *mut c_void,
    gfp: bindings::gfp_t,
) -> c_int {
    // SAFETY: the C contract of `btree_insert`.
    unsafe {
        if val.is_null() {
            // SAFETY: FFI call.
            bindings::BUG();
        }
        btree_insert_level(head, geo, key, val, 1, gfp)
    }
}

/// `merge()` in `lib/btree.c`: merge two sibling nodes.
///
/// # Safety
///
/// Same as the C function: `left` and `right` are live sibling nodes of
/// `parent` at `level`, and `parent` holds them at `lpos` and
/// `lpos + 1`.
unsafe fn merge(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    level: c_int,
    left: *mut usize,
    lfill: c_int,
    right: *mut usize,
    rfill: c_int,
    parent: *mut usize,
    lpos: c_int,
) {
    // SAFETY: the caller guarantees the sibling layout.
    unsafe {
        // Move all keys to the left
        let mut i = 0;
        while i < rfill {
            setkey(geo, left, lfill + i, bkey(geo, right, i));
            setval(geo, left, lfill + i, bval(geo, right, i));
            i += 1;
        }
        // Exchange left and right child in parent
        setval(geo, parent, lpos, right.cast::<c_void>());
        setval(geo, parent, lpos + 1, left.cast::<c_void>());
        // Remove left (formerly right) child from parent
        btree_remove_level(head, geo, bkey(geo, parent, lpos), level + 1);
        bindings::btree_mempool_free(right.cast(), (*head).mempool.cast());
    }
}

/// `rebalance()` in `lib/btree.c`: rebalance or merge after a removal.
///
/// # Safety
///
/// Same as the C function: `child` is the node at `level` under
/// `key`, with `fill` entries.
unsafe fn rebalance(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *mut usize,
    level: c_int,
    child: *mut usize,
    fill: c_int,
) {
    // SAFETY: the caller guarantees the tree and the removal context.
    unsafe {
        if fill == 0 {
            // Because we don't steal entries from a neighbour, this case
            // can happen.  Parent node contains a single child, this
            // node, so merging with a sibling never happens.
            btree_remove_level(head, geo, key, level + 1);
            bindings::btree_mempool_free(child.cast(), (*head).mempool.cast());
            return;
        }

        let parent = find_level(head, geo, key, level + 1);
        let i = getpos(geo, parent, key);

        // Mirrors the C `BUG_ON(bval(geo, parent, i) != child)`.
        if bval(geo, parent, i) != child.cast::<c_void>() {
            // SAFETY: FFI call.
            bindings::BUG();
        }

        if i > 0 {
            let left = bval(geo, parent, i - 1).cast::<usize>();
            let no_left = getfill(geo, left, 0);
            if fill + no_left <= (*geo).no_pairs {
                merge(head, geo, level, left, no_left, child, fill, parent, i - 1);
                return;
            }
        }
        if i + 1 < getfill(geo, parent, i) {
            let right = bval(geo, parent, i + 1).cast::<usize>();
            let no_right = getfill(geo, right, 0);
            if fill + no_right <= (*geo).no_pairs {
                merge(head, geo, level, child, fill, right, no_right, parent, i);
                return;
            }
        }
        // We could also try to steal one entry from the left or right
        // neighbor.  By not doing so we changed the invariant from
        // "all nodes are at least half full" to "no two neighboring
        // nodes can be merged".  Which means that the average fill of
        // all nodes is still half or better.
    }
}

/// `btree_remove_level()` in `lib/btree.c`: remove `key` at `level`.
///
/// Returns the removed value, or `NULL` when the key is not in the tree.
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree and `key` has room
/// for `geo->keylen` longs.
unsafe fn btree_remove_level(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *mut usize,
    level: c_int,
) -> *mut c_void {
    // SAFETY: the C contract of `btree_remove`.
    unsafe {
        if level > (*head).height {
            // we recursed all the way up
            (*head).height = 0;
            (*head).node = core::ptr::null_mut();
            return core::ptr::null_mut();
        }

        let node = find_level(head, geo, key, level);
        let pos = getpos(geo, node, key);
        let fill = getfill(geo, node, pos);
        if (level == 1) && (keycmp(geo, node, pos, key) != 0) {
            return core::ptr::null_mut();
        }
        let ret = bval(geo, node, pos);

        // remove and shift
        let mut i = pos;
        while i < fill - 1 {
            setkey(geo, node, i, bkey(geo, node, i + 1));
            setval(geo, node, i, bval(geo, node, i + 1));
            i += 1;
        }
        clearpair(geo, node, fill - 1);

        if fill - 1 < (*geo).no_pairs / 2 {
            if level < (*head).height {
                rebalance(head, geo, key, level, node, fill - 1);
            } else if fill - 1 == 1 {
                btree_shrink(head, geo);
            }
        }

        ret
    }
}

/// `btree_remove()` in `lib/btree.c`: remove the entry under `key`.
///
/// Returns the removed entry, or `NULL` if the key was not found.
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree, `geo` is one of
/// the three geometry objects, and `key` has room for `geo->keylen`
/// longs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_remove_rs(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *mut usize,
) -> *mut c_void {
    // SAFETY: the C contract of `btree_remove`.
    unsafe {
        if (*head).height == 0 {
            return core::ptr::null_mut();
        }

        btree_remove_level(head, geo, key, 1)
    }
}

/// `btree_merge()` in `lib/btree.c`: move every entry of `victim` into
/// `target`.
///
/// Returns zero if the trees were merged successfully, or a negative error
/// code when a node allocation fails, in which case both trees might have
/// been partially merged.
///
/// # Safety
///
/// Same as the C function: `target` and `victim` hold live trees (not
/// the same one), `geo` is one of the three geometry objects, and `gfp`
/// is valid for node allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_merge_rs(
    target: *mut bindings::btree_head,
    victim: *mut bindings::btree_head,
    geo: *mut Geo,
    gfp: bindings::gfp_t,
) -> c_int {
    // SAFETY: the C contract of `btree_merge`.
    unsafe {
        let mut key = [0 as usize; MAX_KEYLEN];
        let mut dup = [0 as usize; MAX_KEYLEN];

        // Mirrors the C `BUG_ON(target == victim)`.
        if target == victim {
            // SAFETY: FFI call.
            bindings::BUG();
        }

        if (*target).node.is_null() {
            // target is empty, just copy fields over
            (*target).node = (*victim).node;
            (*target).height = (*victim).height;
            btree_init_head(victim);
            return 0;
        }

        // TODO: This needs some optimizations.  Currently we do three tree
        // walks to remove a single object from the victim.
        loop {
            let val = btree_last(victim, geo, key.as_mut_ptr());
            if val.is_null() {
                break;
            }
            let err = btree_insert(target, geo, key.as_mut_ptr(), val, gfp);
            if err != 0 {
                return err;
            }
            // We must make a copy of the key, as the original will get
            // mangled inside btree_remove.
            longcpy(dup.as_mut_ptr(), key.as_mut_ptr(), (*geo).keylen as usize);
            btree_remove(victim, geo, dup.as_mut_ptr());
        }
        0
    }
}

/// `btree_last()` body, shared with `btree_last_rs()` and
/// `btree_merge_rs()`.
///
/// # Safety
///
/// Same contract as `btree_last_rs()`.
unsafe fn btree_last(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *mut usize,
) -> *mut c_void {
    // SAFETY: the caller guarantees the tree and the key buffer.
    unsafe {
        let mut height = (*head).height;
        let mut node = (*head).node;

        if height == 0 {
            return core::ptr::null_mut();
        }

        while height > 1 {
            node = bval(geo, node, 0).cast::<usize>();
            height -= 1;
        }

        longcpy(key, bkey(geo, node, 0), (*geo).keylen as usize);
        bval(geo, node, 0)
    }
}

/// `btree_insert()` body, shared with `btree_insert_rs()` and
/// `btree_merge_rs()`.
///
/// # Safety
///
/// Same contract as `btree_insert_rs()`.
unsafe fn btree_insert(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *mut usize,
    val: *mut c_void,
    gfp: bindings::gfp_t,
) -> c_int {
    // SAFETY: the caller guarantees the tree, key, value and flags.
    unsafe {
        if val.is_null() {
            // SAFETY: FFI call.
            bindings::BUG();
        }
        btree_insert_level(head, geo, key, val, 1, gfp)
    }
}

/// `btree_remove()` body, shared with `btree_remove_rs()` and
/// `btree_merge_rs()`.
///
/// # Safety
///
/// Same contract as `btree_remove_rs()`.
unsafe fn btree_remove(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    key: *mut usize,
) -> *mut c_void {
    // SAFETY: the caller guarantees the tree and the key buffer.
    unsafe {
        if (*head).height == 0 {
            return core::ptr::null_mut();
        }

        btree_remove_level(head, geo, key, 1)
    }
}

/// The untyped `void (*)(void *, unsigned long, unsigned long *, size_t,
/// void *)` visitor of `btree_visitor()`.
type VisitorFn = unsafe extern "C" fn(
    elem: *mut c_void,
    opaque: usize,
    key: *mut usize,
    index: usize,
    func2: *mut c_void,
);

/// `__btree_for_each()` in `lib/btree.c`: walk the tree in order.
///
/// Calls `func` for every entry; with `reap` set, frees every visited
/// node.  Returns the number of visited entries.
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree, `func` matches the
/// visitor contract, and `func2` is whatever the visitor expects.
unsafe fn btree_for_each(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    node: *mut usize,
    opaque: usize,
    func: VisitorFn,
    func2: *mut c_void,
    reap: c_int,
    height: c_int,
    mut count: usize,
) -> usize {
    // SAFETY: the caller guarantees the tree and the visitor.
    unsafe {
        let mut i = 0;
        while i < (*geo).no_pairs {
            let child = bval(geo, node, i);
            if child.is_null() {
                break;
            }
            if height > 1 {
                count = btree_for_each(
                    head,
                    geo,
                    child.cast::<usize>(),
                    opaque,
                    func,
                    func2,
                    reap,
                    height - 1,
                    count,
                );
            } else {
                func(child, opaque, bkey(geo, node, i), count, func2);
                count += 1;
            }
            i += 1;
        }
        if reap != 0 {
            bindings::btree_mempool_free(node.cast(), (*head).mempool.cast());
        }
        count
    }
}

/// `visitorl_t` in `include/linux/btree-type.h`: the typed visitor.
type VisitorlT = unsafe extern "C" fn(elem: *mut c_void, opaque: usize, key: usize, index: usize);

/// `visitor32_t` in `include/linux/btree-type.h`: the typed visitor.
type Visitor32T = unsafe extern "C" fn(elem: *mut c_void, opaque: usize, key: u32, index: usize);

/// `visitor64_t` in `include/linux/btree-type.h`: the typed visitor.
type Visitor64T = unsafe extern "C" fn(elem: *mut c_void, opaque: usize, key: u64, index: usize);

/// `visitor128_t` in `include/linux/btree-128.h`: the typed visitor.
type Visitor128T =
    unsafe extern "C" fn(elem: *mut c_void, opaque: usize, lo: u64, hi: u64, index: usize);

/// `empty()` in `lib/btree.c`: the no-op visitor used when `func2` is
/// NULL.
unsafe extern "C" fn empty(
    _elem: *mut c_void,
    _opaque: usize,
    _key: *mut usize,
    _index: usize,
    _func2: *mut c_void,
) {
}

/// `visitorl()` in `lib/btree.c`: adapt an untyped key to `visitorl_t`.
///
/// # Safety
///
/// Same as the C function: `__func` is a `visitorl_t` and `key`
/// points at one long.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn visitorl_rs(
    elem: *mut c_void,
    opaque: usize,
    key: *mut usize,
    index: usize,
    func2: *mut c_void,
) {
    // SAFETY: the C contract of `visitorl`.
    unsafe {
        let func: VisitorlT = core::mem::transmute(func2);
        func(elem, opaque, *key, index);
    }
}

/// `visitor32()` in `lib/btree.c`: adapt an untyped key to
/// `visitor32_t`.
///
/// # Safety
///
/// Same as the C function: `__func` is a `visitor32_t` and `__key`
/// points at one u32.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn visitor32_rs(
    elem: *mut c_void,
    opaque: usize,
    key: *mut usize,
    index: usize,
    func2: *mut c_void,
) {
    // SAFETY: the C contract of `visitor32`.
    unsafe {
        let func: Visitor32T = core::mem::transmute(func2);
        func(elem, opaque, *key.cast::<u32>(), index);
    }
}

/// `visitor64()` in `lib/btree.c`: adapt an untyped key to
/// `visitor64_t`.
///
/// # Safety
///
/// Same as the C function: `__func` is a `visitor64_t` and `__key`
/// points at one u64.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn visitor64_rs(
    elem: *mut c_void,
    opaque: usize,
    key: *mut usize,
    index: usize,
    func2: *mut c_void,
) {
    // SAFETY: the C contract of `visitor64`.
    unsafe {
        let func: Visitor64T = core::mem::transmute(func2);
        func(elem, opaque, *key.cast::<u64>(), index);
    }
}

/// `visitor128()` in `lib/btree.c`: adapt an untyped key to
/// `visitor128_t`.
///
/// # Safety
///
/// Same as the C function: `__func` is a `visitor128_t` and `__key`
/// points at two u64s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn visitor128_rs(
    elem: *mut c_void,
    opaque: usize,
    key: *mut usize,
    index: usize,
    func2: *mut c_void,
) {
    // SAFETY: the C contract of `visitor128`.
    unsafe {
        let func: Visitor128T = core::mem::transmute(func2);
        func(
            elem,
            opaque,
            *key.cast::<u64>(),
            *key.cast::<u64>().add(1),
            index,
        );
    }
}

/// `btree_visitor()` in `lib/btree.c`: visit every entry in order.
///
/// Returns the number of visited entries.
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree, `geo` is one of
/// the three geometry objects, and `func`/`func2` follow the visitor
/// contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_visitor_rs(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    opaque: usize,
    func: Option<VisitorFn>,
    func2: *mut c_void,
) -> usize {
    // SAFETY: the C contract of `btree_visitor`.
    unsafe {
        let func = if func2.is_null() {
            empty
        } else {
            // SAFETY: `func2` non-NULL means the caller passed a real
            // visitor; a NULL one crashes in C the same way.
            func.unwrap_unchecked()
        };
        if (*head).node.is_null() {
            0
        } else {
            btree_for_each(
                head,
                geo,
                (*head).node,
                opaque,
                func,
                func2,
                0,
                (*head).height,
                0,
            )
        }
    }
}

/// `btree_grim_visitor()` in `lib/btree.c`: visit every entry in order
/// and destroy the tree.
///
/// Returns the number of visited entries; the head is reset to empty.
///
/// # Safety
///
/// Same as the C function: `head` holds a live tree, `geo` is one of
/// the three geometry objects, and `func`/`func2` follow the visitor
/// contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_grim_visitor_rs(
    head: *mut bindings::btree_head,
    geo: *mut Geo,
    opaque: usize,
    func: Option<VisitorFn>,
    func2: *mut c_void,
) -> usize {
    // SAFETY: the C contract of `btree_grim_visitor`.
    unsafe {
        let func = if func2.is_null() {
            empty
        } else {
            // SAFETY: `func2` non-NULL means the caller passed a real
            // visitor; a NULL one crashes in C the same way.
            func.unwrap_unchecked()
        };
        let mut count = 0;
        if !(*head).node.is_null() {
            count = btree_for_each(
                head,
                geo,
                (*head).node,
                opaque,
                func,
                func2,
                1,
                (*head).height,
                0,
            );
        }
        btree_init_head(head);
        count
    }
}

/// `btree_module_init()` in `lib/btree.c`: create the `btree_node`
/// slab cache.
///
/// Called from the C `module_init()` in `lib/btree.c`; the C side keeps
/// the initcall because the `kernel` crate has no initcall surface.
///
/// # Safety
///
/// Called once per boot from the C module init, before any btree use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_module_init_rs() -> c_int {
    // SAFETY: the raw pointer avoids a direct `static mut` reference (the
    // sg_pool shape); the write happens once at init.
    let cachep = core::ptr::addr_of_mut!(BTREE_CACHEP);
    unsafe {
        *cachep = bindings::btree_kmem_cache_create(
            c"btree_node".as_ptr().cast::<u8>(),
            NODESIZE as u32,
            0,
            bindings::SLAB_HWCACHE_ALIGN,
        );
    }
    0
}

/// `btree_module_exit()` in `lib/btree.c`: destroy the `btree_node`
/// slab cache.
///
/// Called from the C `module_exit()` in `lib/btree.c`.
///
/// # Safety
///
/// Called once per shutdown from the C module exit, after any btree use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn btree_module_exit_rs() {
    // SAFETY: the raw pointer avoids a direct `static mut` reference (the
    // sg_pool shape); the cache was created at init.
    let cachep = core::ptr::addr_of!(BTREE_CACHEP);
    unsafe {
        bindings::btree_kmem_cache_destroy(*cachep);
    }
}
