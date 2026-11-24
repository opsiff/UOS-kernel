// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the interval tree, the C ABI facade for
//! `lib/interval_tree.c`.
//!
//! `lib/interval_tree.c` cannot call the Rust API directly: it goes through
//! these `extern "C"` symbols, and it keeps doing so, because the C file
//! carries the `EXPORT_SYMBOL_GPL()`s.  With `CONFIG_RUST=n` the original C
//! implementation in `lib/interval_tree.c` is used instead, so a kernel
//! without Rust support still links.
//!
//! The entry points mirror `interval_tree_insert()`,
//! `interval_tree_remove()`, `interval_tree_subtree_search()`,
//! `interval_tree_iter_first()` and `interval_tree_iter_next()` of the
//! `INTERVAL_TREE_DEFINE()` instantiation (lib/interval_tree.c:10-12), plus
//! the span iterator `interval_tree_span_iter_first()`,
//! `interval_tree_span_iter_next()` and
//! `interval_tree_span_iter_advance()` when
//! `CONFIG_INTERVAL_TREE_SPAN_ITER` is enabled.  The
//! `interval_tree_node` / `interval_tree_span_iter` layouts come from
//! bindgen (`include/linux/interval_tree.h`): the mm, drm, vfio and iommu
//! callers own that memory, so the two sides cannot disagree on layout.
//!
//! The rb_node plumbing splits exactly like the timerqueue port
//! (commit 0ef0408e39880, "lib: timerqueue: add the Rust implementation and C
//! helpers"): `rb_link_node()` and the augmented cached insert/erase are
//! static inlines in `rbtree.h` / `rbtree_augmented.h`, so
//! `rust/helpers/interval_tree.c` wraps them together with the per-tree
//! augment callbacks, while the interval logic itself (the descent, the
//! subtree search and the iteration) lives here line for line with the C
//! template.

use core::ptr::null_mut;

use crate::bindings;

/// `rb_entry()` for the `rb` member of `struct interval_tree_node`
/// (include/linux/interval_tree_generic.h).
///
/// The interval tree node embeds the `rb_node` as the first member, so the
/// subtraction is zero today, but it is spelled with `offset_of!` so the
/// code stays correct if the layout ever changes.
///
/// This is pure pointer arithmetic: the unsafe part is dereferencing the
/// result, which every caller does inside an `unsafe` block under the same
/// guarantees as the C `rb_entry()`.
fn interval_tree_node_entry(rb: *mut bindings::rb_node) -> *mut bindings::interval_tree_node {
    // SAFETY: `offset_of!` is compile-time arithmetic; the caller guarantees
    // that `rb` points at the `rb` member of a live `interval_tree_node`, so
    // `byte_sub` stays within the same allocation.
    unsafe { rb.byte_sub(core::mem::offset_of!(bindings::interval_tree_node, rb)) }
        .cast::<bindings::interval_tree_node>()
}

/// Body of the `_subtree_search()` template (include/linux/interval_tree_generic.h),
/// shared by `interval_tree_iter_first_rs()` and `interval_tree_iter_next_rs()`.
///
/// Returns the leftmost node in `node`'s subtree whose interval intersects
/// `[start; last]`, or NULL.
///
/// # Safety
///
/// `node` must be non-NULL and the loop invariant `start <=
/// node->__subtree_last` must hold (the C template relies on the same
/// invariant, which also guarantees the `rb_right` descent never walks off
/// the tree).
unsafe fn subtree_search(
    mut node: *mut bindings::interval_tree_node,
    start: usize,
    last: usize,
) -> *mut bindings::interval_tree_node {
    loop {
        // Loop invariant: start <= node->__subtree_last (Cond2 is satisfied
        // by one of the subtree nodes).
        if !unsafe { (*node).rb.rb_left }.is_null() {
            // SAFETY: rb_left is non-NULL, so its rb_entry() is a live node.
            let left = interval_tree_node_entry(unsafe { (*node).rb.rb_left });
            if start <= unsafe { (*left).__subtree_last } {
                node = left;
                continue;
            }
        }
        if unsafe { (*node).start } <= last {
            // Cond1 holds.
            if start <= unsafe { (*node).last } {
                // Cond2 holds: this is the leftmost match.
                return node;
            }
            // SAFETY: by the loop invariant the right subtree satisfies
            // Cond2, so rb_right is non-NULL here.
            node = interval_tree_node_entry(unsafe { (*node).rb.rb_right });
            continue;
        }
        // Cond1 fails: no node to the right can match either.
        return null_mut();
    }
}

/// interval_tree_insert(), C ABI entry point, see include/linux/interval_tree.h.
///
/// Inserts `node` into the augmented cached tree `root`, maintaining the
/// `__subtree_last` maxima on the way down exactly like the
/// `INTERVAL_TREE_DEFINE()` template.
///
/// # Safety
///
/// `node` must point to an unlinked `interval_tree_node` and `root` to
/// an initialized `rb_root_cached`, exactly as the C implementation
/// requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interval_tree_insert_rs(
    node: *mut bindings::interval_tree_node,
    root: *mut bindings::rb_root_cached,
) {
    // SAFETY: node and root are valid per the contract; the link pointer
    // walk below matches the C template.
    let mut link: *mut *mut bindings::rb_node = unsafe { &raw mut (*root).rb_root.rb_node };
    let mut rb_parent: *mut bindings::rb_node = null_mut();
    let start = unsafe { (*node).start };
    let last = unsafe { (*node).last };
    let mut leftmost = true;

    while !unsafe { *link }.is_null() {
        rb_parent = unsafe { *link };
        // SAFETY: rb_parent came from the tree, so it is a live node.
        let parent = interval_tree_node_entry(rb_parent);
        if unsafe { (*parent).__subtree_last } < last {
            unsafe { (*parent).__subtree_last = last };
        }
        if start < unsafe { (*parent).start } {
            // SAFETY: parent is a live node; the link points into its
            // rb_left field for the next descent step.
            link = unsafe { &raw mut (*parent).rb.rb_left };
        } else {
            // SAFETY: as above, into rb_right.
            link = unsafe { &raw mut (*parent).rb.rb_right };
            leftmost = false;
        }
    }
    // SAFETY: node is a live unlinked node per the contract; the store
    // mirrors the C template's node->__subtree_last = last.
    unsafe { (*node).__subtree_last = last };
    // SAFETY: link points at the child slot chosen by the walk and rb_parent
    // is that slot's parent (or NULL at the root); the helper writes the
    // parent link and color, and completes the augmented rotations in C.
    unsafe { bindings::rb_link_node(&raw mut (*node).rb, rb_parent, link) };
    // SAFETY: leftmost reflects whether every descent took the left branch;
    // the C helper keeps root->rb_leftmost and the subtree maxima consistent.
    unsafe { bindings::interval_tree_rb_insert(&raw mut (*node).rb, root, leftmost) };
}

/// interval_tree_remove(), C ABI entry point, see include/linux/interval_tree.h.
///
/// Removes `node` from the augmented cached tree `root`.
///
/// # Safety
///
/// `node` must be linked in `root`, exactly as the C implementation
/// requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interval_tree_remove_rs(
    node: *mut bindings::interval_tree_node,
    root: *mut bindings::rb_root_cached,
) {
    // SAFETY: the whole augmented erase (rebalance, leftmost cache and
    // subtree maxima) lives in the C static inline; node and root are valid
    // per the contract.
    unsafe { bindings::interval_tree_rb_erase(&raw mut (*node).rb, root) };
}

/// interval_tree_subtree_search(), C ABI entry point, see
/// include/linux/interval_tree.h.
///
/// Searches `node`'s subtree for the leftmost node intersecting
/// `[start; last]`.
///
/// # Safety
///
/// `node` must be a live node and `start <= node->__subtree_last` must
/// hold, exactly as the C implementation requires.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interval_tree_subtree_search_rs(
    node: *mut bindings::interval_tree_node,
    start: usize,
    last: usize,
) -> *mut bindings::interval_tree_node {
    // SAFETY: the caller upholds the C contract, including the loop
    // invariant.
    unsafe { subtree_search(node, start, last) }
}

/// interval_tree_iter_first(), C ABI entry point, see
/// include/linux/interval_tree.h.
///
/// Returns the first node intersecting `[start; last]`, or NULL.
///
/// # Safety
///
/// `root` must point to an initialized `rb_root_cached`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interval_tree_iter_first_rs(
    root: *mut bindings::rb_root_cached,
    start: usize,
    last: usize,
) -> *mut bindings::interval_tree_node {
    if unsafe { (*root).rb_root.rb_node }.is_null() {
        return null_mut();
    }
    // SAFETY: the root is non-empty per the check above, so the rb_entry()
    // is a live node carrying the whole-tree __subtree_last.
    let node = interval_tree_node_entry(unsafe { (*root).rb_root.rb_node });
    if unsafe { (*node).__subtree_last } < start {
        return null_mut();
    }
    // SAFETY: rb_leftmost is maintained non-NULL whenever the tree is
    // non-empty (rb_insert_augmented_cached() sets it on the leftmost path).
    let leftmost = interval_tree_node_entry(unsafe { (*root).rb_leftmost });
    if unsafe { (*leftmost).start } > last {
        return null_mut();
    }
    // SAFETY: the fast-path checks establish the subtree_search invariant.
    unsafe { subtree_search(node, start, last) }
}

/// interval_tree_iter_next(), C ABI entry point, see
/// include/linux/interval_tree.h.
///
/// Returns the next node after `node` intersecting `[start; last]`, or
/// NULL.
///
/// # Safety
///
/// `node` must be a live node returned by `interval_tree_iter_first()` or
/// a previous `interval_tree_iter_next()` for the same `[start; last]`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interval_tree_iter_next_rs(
    mut node: *mut bindings::interval_tree_node,
    start: usize,
    last: usize,
) -> *mut bindings::interval_tree_node {
    // SAFETY: node is live per the contract.
    let mut rb = unsafe { (*node).rb.rb_right };
    loop {
        // Loop invariants: Cond1: ITSTART(node) <= last; rb ==
        // node->rb.rb_right.  First, search the right subtree if suitable.
        if !rb.is_null() {
            // SAFETY: rb is non-NULL, so its rb_entry() is a live node.
            let right = interval_tree_node_entry(rb);
            if start <= unsafe { (*right).__subtree_last } {
                // SAFETY: the right subtree satisfies Cond2, so the search
                // terminates with a match.
                return unsafe { subtree_search(right, start, last) };
            }
        }
        // Move up the tree until we come from a node's left child.
        loop {
            // SAFETY: rb_parent() is the parent-color field masked, exactly
            // like the C macro; the cast keeps the two color bits off.
            let parent = ((unsafe { (*node).rb.__rb_parent_color }) & !3) as *mut bindings::rb_node;
            if parent.is_null() {
                return null_mut();
            }
            // SAFETY: node is a live node; prev is its rb member address.
            let prev = unsafe { &raw mut (*node).rb };
            // SAFETY: parent is a live node in the tree (the walk came from
            // a child pointer of it).
            node = interval_tree_node_entry(parent);
            rb = unsafe { (*node).rb.rb_right };
            if prev != rb {
                break;
            }
        }
        // Check if the node intersects [start; last].
        if last < unsafe { (*node).start } {
            // !Cond1: no further node can match.
            return null_mut();
        } else if start <= unsafe { (*node).last } {
            // Cond2: this node matches.
            return node;
        }
    }
}

/// interval_tree_span_iter_next_gap() (lib/interval_tree.c, under
/// CONFIG_INTERVAL_TREE_SPAN_ITER): rolls nodes[1] into nodes[0] by
/// advancing nodes[1] to the end of a contiguous span of nodes.
///
/// # Safety
///
/// `state` must be a live `interval_tree_span_iter` with a non-NULL
/// `nodes[1]`, exactly as in the C implementation.
#[cfg(CONFIG_INTERVAL_TREE_SPAN_ITER)]
unsafe fn span_iter_next_gap(state: *mut bindings::interval_tree_span_iter) {
    // SAFETY: per the contract nodes[1] is non-NULL on entry.
    let mut cur = unsafe { (*state).nodes[1] };
    // SAFETY: state is live and nodes[0] will hold a live node below.
    unsafe { (*state).nodes[0] = cur };
    loop {
        // SAFETY: cur is a live node: it starts as the non-NULL nodes[1] and
        // every iter_next() result is either a live node or NULL.
        let node0 = unsafe { (*state).nodes[0] };
        if unsafe { (*cur).last } > unsafe { (*node0).last } {
            // SAFETY: cur and node0 are live nodes.
            unsafe { (*state).nodes[0] = cur };
        }
        // SAFETY: cur is a live node; the iteration uses the same first and
        // last index the span iterator was started with.
        cur = unsafe { interval_tree_iter_next_rs(cur, (*state).first_index, (*state).last_index) };
        if cur.is_null() {
            break;
        }
        // SAFETY: node0 is live; cur is non-NULL here.
        let last0 = unsafe { (*(*state).nodes[0]).last };
        if last0 >= unsafe { (*cur).start } || last0 + 1 == unsafe { (*cur).start } {
            // The node continues the current contiguous used span.
            continue;
        }
        break;
    }
    // SAFETY: state is live; this is the new nodes[1] (next gap start), or
    // NULL when the span reached last_index.
    unsafe { (*state).nodes[1] = cur };
}

/// interval_tree_span_iter_first(), C ABI entry point, see
/// include/linux/interval_tree.h.
///
/// Initializes `iter` to the first used/hole span of `itree` inside
/// `[first_index; last_index]`.
///
/// # Safety
///
/// `iter` must point to a writable `interval_tree_span_iter` and
/// `itree` to an initialized `rb_root_cached`.
#[cfg(CONFIG_INTERVAL_TREE_SPAN_ITER)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interval_tree_span_iter_first_rs(
    iter: *mut bindings::interval_tree_span_iter,
    itree: *mut bindings::rb_root_cached,
    first_index: usize,
    last_index: usize,
) {
    // SAFETY: iter is writable per the contract.
    unsafe {
        (*iter).first_index = first_index;
        (*iter).last_index = last_index;
        (*iter).nodes[0] = null_mut();
    }
    // SAFETY: itree is initialized per the contract.
    unsafe { (*iter).nodes[1] = interval_tree_iter_first_rs(itree, first_index, last_index) };
    if unsafe { (*iter).nodes[1] }.is_null() {
        // No nodes intersect the span: the whole span is a hole.
        // SAFETY: iter is writable; the union aliases start_hole/start_used.
        unsafe {
            (*iter).__bindgen_anon_1.start_hole = first_index;
            (*iter).__bindgen_anon_2.last_hole = last_index;
            (*iter).is_hole = 1;
        }
        return;
    }
    if unsafe { (*(*iter).nodes[1]).start } > first_index {
        // Leading hole on the first iteration.
        // SAFETY: iter is writable and nodes[1] is live.
        unsafe {
            (*iter).__bindgen_anon_1.start_hole = first_index;
            (*iter).__bindgen_anon_2.last_hole = (*(*iter).nodes[1]).start - 1;
            (*iter).is_hole = 1;
        }
        // SAFETY: the same contract as the C iterator.
        unsafe { span_iter_next_gap(iter) };
        return;
    }
    // Starting inside a used span.
    // SAFETY: iter is writable; the union aliases start_hole/start_used.
    unsafe {
        (*iter).__bindgen_anon_1.start_used = first_index;
        (*iter).is_hole = 0;
    }
    // SAFETY: the same contract as the C iterator.
    unsafe { span_iter_next_gap(iter) };
    // SAFETY: nodes[0] is non-NULL (it was just rolled in from nodes[1]).
    let last_used = unsafe { (*(*iter).nodes[0]).last };
    // SAFETY: iter is writable; the union aliases last_hole/last_used.
    unsafe { (*iter).__bindgen_anon_2.last_used = last_used };
    if last_used >= last_index {
        // SAFETY: iter is writable; this marks the iteration finished.
        unsafe {
            (*iter).__bindgen_anon_2.last_used = last_index;
            (*iter).nodes[0] = null_mut();
            (*iter).nodes[1] = null_mut();
        }
    }
}

/// interval_tree_span_iter_next(), C ABI entry point, see
/// include/linux/interval_tree.h.
///
/// Advances `iter` to the next used/hole span, toggling between used and
/// hole until the whole `[first_index; last_index]` range is covered.
///
/// # Safety
///
/// `iter` must point to a live `interval_tree_span_iter` in a state
/// produced by `interval_tree_span_iter_first()` or a previous
/// `interval_tree_span_iter_next()`.
#[cfg(CONFIG_INTERVAL_TREE_SPAN_ITER)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interval_tree_span_iter_next_rs(
    iter: *mut bindings::interval_tree_span_iter,
) {
    if unsafe { (*iter).nodes[0] }.is_null() && unsafe { (*iter).nodes[1] }.is_null() {
        // SAFETY: iter is writable; -1 is the "done" sentinel.
        unsafe { (*iter).is_hole = -1 };
        return;
    }
    if unsafe { (*iter).is_hole } != 0 {
        // SAFETY: iter is live and holds a hole span; the union aliases
        // start_hole/start_used and last_hole/last_used.
        unsafe { (*iter).__bindgen_anon_1.start_used = (*iter).__bindgen_anon_2.last_hole + 1 };
        // SAFETY: the hole branch guarantees nodes[0] is non-NULL.
        let last_used = unsafe { (*(*iter).nodes[0]).last };
        unsafe { (*iter).__bindgen_anon_2.last_used = last_used };
        if last_used >= unsafe { (*iter).last_index } {
            // SAFETY: iter is writable; this marks the iteration finished.
            unsafe {
                (*iter).__bindgen_anon_2.last_used = (*iter).last_index;
                (*iter).nodes[0] = null_mut();
                (*iter).nodes[1] = null_mut();
            }
        }
        unsafe { (*iter).is_hole = 0 };
        return;
    }
    if unsafe { (*iter).nodes[1] }.is_null() {
        // Trailing hole.
        // SAFETY: iter is live; nodes[0] is non-NULL here.
        unsafe {
            (*iter).__bindgen_anon_1.start_hole = (*(*iter).nodes[0]).last + 1;
            (*iter).__bindgen_anon_2.last_hole = (*iter).last_index;
            (*iter).nodes[0] = null_mut();
            (*iter).is_hole = 1;
        }
        return;
    }
    // Must have both nodes[0] and nodes[1]: interior hole.
    // SAFETY: iter is live and both nodes are non-NULL.
    unsafe {
        (*iter).__bindgen_anon_1.start_hole = (*(*iter).nodes[0]).last + 1;
        (*iter).__bindgen_anon_2.last_hole = (*(*iter).nodes[1]).start - 1;
        (*iter).is_hole = 1;
    }
    // SAFETY: the same contract as the C iterator.
    unsafe { span_iter_next_gap(iter) };
}

/// interval_tree_span_iter_advance(), C ABI entry point, see
/// include/linux/interval_tree.h.
///
/// Advances the iterator to start at `new_index`, avoiding full searches
/// when the iterator is already positioned there.
///
/// # Safety
///
/// `iter` must be live as for `interval_tree_span_iter_next()` and
/// `itree` an initialized `rb_root_cached`.
#[cfg(CONFIG_INTERVAL_TREE_SPAN_ITER)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn interval_tree_span_iter_advance_rs(
    iter: *mut bindings::interval_tree_span_iter,
    itree: *mut bindings::rb_root_cached,
    new_index: usize,
) {
    if unsafe { (*iter).is_hole } == -1 {
        return;
    }
    // SAFETY: iter is writable.
    unsafe { (*iter).first_index = new_index };
    if new_index > unsafe { (*iter).last_index } {
        // SAFETY: iter is writable; -1 is the "done" sentinel.
        unsafe { (*iter).is_hole = -1 };
        return;
    }
    // Rely on the union aliasing hole/used.
    if unsafe { (*iter).__bindgen_anon_1.start_hole } <= new_index
        && new_index <= unsafe { (*iter).__bindgen_anon_2.last_hole }
    {
        // SAFETY: iter is writable.
        unsafe { (*iter).__bindgen_anon_1.start_hole = new_index };
        return;
    }
    if new_index == unsafe { (*iter).__bindgen_anon_2.last_hole } + 1 {
        // SAFETY: the same contract as the C iterator.
        unsafe { interval_tree_span_iter_next_rs(iter) };
    } else {
        // SAFETY: the same contract as the C iterator.
        let last_index = unsafe { (*iter).last_index };
        unsafe { interval_tree_span_iter_first_rs(iter, itree, new_index, last_index) };
    }
}
