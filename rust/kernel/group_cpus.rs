// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of `group_cpus_evenly()`, the C ABI facade for
//! `lib/group_cpus.c`.
//!
//! With `CONFIG_RUST` the C file forwards `group_cpus_evenly()` to the
//! `group_cpus_evenly_rs()` symbol below, so the export shell stays the
//! ABI owner in both states; the single `EXPORT_SYMBOL_GPL()` and the
//! module ABI stay identical.  With `CONFIG_RUST=n` the original C
//! implementation below the `#else` is used instead, so a kernel
//! without Rust support still links.
//!
//! The entry point mirrors `group_cpus_evenly()`
//! (lib/group_cpus.c:488): spread `numgrps` groups over the CPUs with
//! CPU and NUMA locality, present CPUs first, then the remaining
//! possible CPUs, guaranteeing that every CPU is covered and no CPU
//! lands in two groups.  The returned `struct cpumask` array is
//! `kcalloc()`-ed, `*nummasks` receives the number of initialized
//! masks, and the caller owns and `kfree()`s the array, exactly like
//! the C contract.
//!
//! All the lib/group_cpus.c line references below point at the C
//! baseline (b6e1e287947b8) bodies, which this branch preserves in the
//! `#else` half of the shell; on the wired tip they sit 13 lines lower.
//!
//! All the topology and cpumask/nodemask bit operations are reached
//! through the helpers in `rust/helpers/group_cpus.c`: the iteration
//! and set/and/or operations are static inline in
//! include/linux/cpumask.h and include/linux/nodemask.h, so bindgen does
//! not emit callable symbols for them.  The same applies to
//! `topology_sibling_cpumask()` / `topology_cluster_cpumask()` /
//! `cpu_to_node()`, which are per-arch macros or static inlines.
//! `kzalloc_objs()` is a macro over `kzalloc_noprof` and
//! `data_race(cpu_present_mask)` has no function form, so both go
//! through helpers as well.
//!
//! # Divergence from C
//!
//! 1. The four `WARN_ON_ONCE()` calls (lib/group_cpus.c:201 and :206
//!    in `alloc_groups_to_nodes()`, :390 in
//!    `__try_group_cluster_cpus()`, :455 in `__group_cpus_evenly()`)
//!    become `pr_warn_once!()`: the C side emits a full WARN header
//!    with a stack trace, the Rust macro prints a one-line message and
//!    fires once per callsite the same way (rust/kernel/timerqueue.rs
//!    documents the same substitution).
//! 2. `alloc_node_to_cpumask()` allocates one contiguous zeroed
//!    `struct cpumask` array with a single `kcalloc()` instead of an
//!    array of `cpumask_var_t` plus one `zalloc_cpumask_var()` per
//!    node.  Both states end with `nr_node_ids` zeroed node masks and
//!    the same NULL-on-failure contract.  Nothing outside the function
//!    observes the allocation shape; the only observable difference is
//!    footprint: with `CONFIG_CPUMASK_OFFSTACK=y` the single block is
//!    `nr_node_ids * sizeof(struct cpumask)` bytes where the C baseline
//!    pays one small block per node, and the failure probabilities under
//!    fragmentation differ accordingly.
//! 3. `nmsk`/`npresmsk` use the `CpumaskVar` abstraction
//!    (rust/kernel/cpumask.rs), which handles the
//!    `CONFIG_CPUMASK_OFFSTACK` and inline-storage configurations;
//!    `zalloc_cpumask_var()`/`free_cpumask_var()` are the same calls
//!    the C baseline makes.
//! 4. The `sort()` of the node/cluster bookkeeping array is the C
//!    `sort()` from lib/sort.c reached through
//!    `rust_helper_group_cpus_sort_node_groups()`: lib/sort.c's
//!    heapsort tie behavior is only reproducible by calling the same
//!    function, and the C comparator
//!    `ln->ncpus - rn->ncpus` (unsigned subtraction, so the
//!    UINT_MAX sentinel entries sort first) cannot be expressed through
//!    the bindgen function-pointer surface without a trampoline.
//!
//! # Removal path
//!
//! The C implementation can be deleted once the consumers no longer
//! reference it in the `CONFIG_RUST=n` configuration:
//!
//! 1. No C call sites left: `git grep -nw group_cpus_evenly --
//!    '*.c' '*.h'` must show only the declaration in
//!    include/linux/group_cpus.h, the forwarder in lib/group_cpus.c and
//!    the `#else` fallback itself (currently four .c consumers:
//!    kernel/irq/affinity.c, block/blk-mq-cpumap.c,
//!    drivers/virtio/virtio_vdpa.c, fs/fuse/virtio_fs.c).
//! 2. The transitional `_rs` name is gone: `git grep -n
//!    group_cpus_evenly_rs -- rust/ lib/ include/` must print nothing,
//!    and the transition-symbol registry entry is removed.
//! 3. `lib/Makefile:330` keeps `group_cpus.o` in the unconditional
//!    `obj-y` list; delete the file and the Makefile line together.
//! 4. Module ABI: if out-of-tree modules still use the symbol, switch
//!    the function to `#[export]` before deleting the C file so the
//!    GPL-only export in ksymtab survives the deletion.

#[cfg(CONFIG_SMP)]
use core::ffi::c_int;
use core::ffi::c_uint;
use core::mem::size_of;
use core::ptr;

use crate::bindings;
#[cfg(CONFIG_SMP)]
use crate::cpumask::CpumaskVar;

/// Layout-compatible copy of the file-private `struct node_groups` in
/// lib/group_cpus.c:100 and rust/helpers/group_cpus.c.  The C union of
/// `ngroups`/`ncpus` collapses into one field: the helper sort
/// compares the field at offset 4 as `ncpus`, the allocation loop
/// writes it back as `ngroups`.
#[cfg(CONFIG_SMP)]
#[repr(C)]
struct NodeGroups {
    id: c_uint,
    ncpus: c_uint,
}

/// `grp_spread_init_one()` (lib/group_cpus.c:14): fill one group mask
/// from `nmsk`, preferring siblings of the first CPU taken.
///
/// # Safety
///
/// `irqmsk` and `nmsk` must point to valid `struct cpumask`
/// objects for the duration of the call.
#[cfg(CONFIG_SMP)]
unsafe fn grp_spread_init_one(
    irqmsk: *mut bindings::cpumask,
    nmsk: *mut bindings::cpumask,
    mut cpus_per_grp: u32,
) {
    while cpus_per_grp > 0 {
        // SAFETY: Guaranteed by the safety requirements of the function.
        let cpu = unsafe { bindings::cpumask_first(nmsk) };

        // Should not happen, but I'm too lazy to think about it
        if cpu >= crate::cpu::nr_cpu_ids() {
            return;
        }

        // SAFETY: `cpu < nr_cpu_ids` was just checked; the masks are valid.
        unsafe {
            bindings::cpumask_clear_cpu(cpu as c_int, nmsk);
            bindings::cpumask_set_cpu(cpu, irqmsk);
        }
        cpus_per_grp -= 1;

        // If the cpu has siblings, use them first
        // SAFETY: `cpu < nr_cpu_ids` was just checked.
        let siblmsk = unsafe { bindings::topology_sibling_cpumask(cpu as c_int) };
        let mut sibl: c_int = -1;
        while cpus_per_grp > 0 {
            // SAFETY: `siblmsk` points to a static per-CPU sibling mask,
            // valid for the duration of the call.
            sibl = unsafe { bindings::cpumask_next(sibl, siblmsk) } as c_int;
            if sibl >= crate::cpu::nr_cpu_ids() as c_int {
                break;
            }
            // SAFETY: `sibl < nr_cpu_ids` was just checked; `nmsk` is valid.
            if !unsafe { bindings::cpumask_test_and_clear_cpu(sibl, nmsk) } {
                continue;
            }
            // SAFETY: `sibl < nr_cpu_ids` was just checked; `irqmsk` is valid.
            unsafe { bindings::cpumask_set_cpu(sibl as u32, irqmsk) };
            cpus_per_grp -= 1;
        }
    }
}

/// `alloc_node_to_cpumask()` (lib/group_cpus.c:45): allocate
/// `nr_node_ids` zeroed per-node masks (one contiguous `kcalloc()`
/// instead of the C baseline's `cpumask_var_t` array, see the
/// divergence note in the module docs).
///
/// Returns NULL on allocation failure.
///
/// # Safety
///
/// There are no safety requirements on the caller: the only operand is
/// the `nr_node_ids` global, and the returned array is fully owned by
/// the caller (free with `free_node_to_cpumask()`).
#[cfg(CONFIG_SMP)]
unsafe fn alloc_node_to_cpumask() -> *mut bindings::cpumask {
    // SAFETY: `nr_node_ids` is a valid global provided by the kernel.
    let nr = unsafe { bindings::nr_node_ids } as usize;
    // SAFETY: the helper wraps kcalloc, the same allocation the C
    // baseline's kzalloc_objs() expands to, including the overflow check.
    unsafe {
        bindings::group_cpus_kcalloc(
            nr,
            size_of::<bindings::cpumask>(),
            crate::alloc::flags::GFP_KERNEL.as_raw(),
        )
        .cast::<bindings::cpumask>()
    }
}

/// `free_node_to_cpumask()` (lib/group_cpus.c:68): free the array
/// allocated by `alloc_node_to_cpumask()`.
///
/// # Safety
///
/// `masks` must be NULL or the pointer returned by
/// `alloc_node_to_cpumask()`.
#[cfg(CONFIG_SMP)]
unsafe fn free_node_to_cpumask(masks: *mut bindings::cpumask) {
    // SAFETY: Guaranteed by the safety requirements of the function.
    unsafe { bindings::kfree(masks.cast()) };
}

/// `build_node_to_cpumask()` (lib/group_cpus.c:77): set every possible
/// CPU in the mask of the node it belongs to.
///
/// # Safety
///
/// `masks` must point to an array of `nr_node_ids` valid zeroed
/// `struct cpumask` objects.
#[cfg(CONFIG_SMP)]
unsafe fn build_node_to_cpumask(masks: *mut bindings::cpumask) {
    let mut cpu: c_int = -1;
    loop {
        // SAFETY: `cpu_possible_mask` is a valid static global mask.
        cpu = unsafe { bindings::cpumask_next(cpu, bindings::cpu_possible_mask()) } as c_int;
        if cpu >= crate::cpu::nr_cpu_ids() as c_int {
            break;
        }
        // SAFETY: `cpu < nr_cpu_ids` was just checked; `cpu_to_node`
        // returns a node id in range of the masks array.
        let node = unsafe { bindings::cpu_to_node(cpu) };
        // SAFETY: `masks[node]` is a valid cpumask in the array.
        unsafe { bindings::cpumask_set_cpu(cpu as u32, masks.add(node as usize)) };
    }
}

/// `get_nodes_in_cpumask()` (lib/group_cpus.c:85): count the possible
/// nodes whose `node_to_cpumask` intersects `mask`, and set those
/// node bits in `nodemsk`.
///
/// # Safety
///
/// `node_to_cpumask` must point to an array of `nr_node_ids` valid
/// masks, `mask` to a valid mask, `nodemsk` to a valid zeroed
/// `nodemask_t`.
#[cfg(CONFIG_SMP)]
unsafe fn get_nodes_in_cpumask(
    node_to_cpumask: *const bindings::cpumask,
    mask: *const bindings::cpumask,
    nodemsk: *mut bindings::nodemask_t,
) -> c_int {
    let mut nodes = 0;

    // Calculate the number of nodes in the supplied affinity mask
    // SAFETY: the helper wraps first_node(node_possible_map); it returns
    // MAX_NUMNODES when no node is set.
    let mut n = unsafe { bindings::first_possible_node() };
    while n < bindings::MAX_NUMNODES {
        // SAFETY: `n < MAX_NUMNODES` and `node_to_cpumask[n]` is valid.
        if unsafe { bindings::cpumask_intersects(mask, node_to_cpumask.add(n as usize)) } {
            // SAFETY: `n < MAX_NUMNODES`; `nodemsk` is valid.
            unsafe { bindings::node_set(n as c_int, nodemsk) };
            nodes += 1;
        }
        // SAFETY: the helper wraps next_node(node_possible_map).
        n = unsafe { bindings::next_possible_node(n as c_int) };
    }
    nodes
}

/// `alloc_groups_to_nodes()` (lib/group_cpus.c:117): after the helper
/// sort, give every active node at least one group and at most its CPU
/// count, proportional to the remaining un-assigned CPUs.
///
/// The full allocation-invariant proof lives in the C baseline comment
/// (lib/group_cpus.c:128-195) and applies verbatim to this transcription.
///
/// # Safety
///
/// `node_groups` must point to `num_nodes` valid zeroed
/// `NodeGroups` entries; `numgrps` must not exceed `numcpus` and
/// `numcpus` must be non-zero when at least one entry is active.
#[cfg(CONFIG_SMP)]
unsafe fn alloc_groups_to_nodes(
    mut numgrps: u32,
    numcpus: u32,
    node_groups: *mut NodeGroups,
    num_nodes: u32,
) {
    // SAFETY: the helper wraps C sort() with the C comparator; the array
    // has `num_nodes` valid entries (divergence note 4 in module docs).
    unsafe { bindings::group_cpus_sort_node_groups(node_groups.cast(), num_nodes as usize) };

    let mut remaining_ncpus = numcpus;

    for n in 0..num_nodes {
        // SAFETY: `n < num_nodes` and the entry is valid.
        let ncpus = unsafe { (*node_groups.add(n as usize)).ncpus };
        if ncpus == c_uint::MAX {
            continue;
        }

        // C: WARN_ON_ONCE(numgrps == 0); see divergence note 1.
        if numgrps == 0 {
            crate::pr_warn_once!("group_cpus: numgrps == 0\n");
        }

        // The wrapping multiplication mirrors the C unsigned arithmetic;
        // `remaining_ncpus` is non-zero whenever an active entry is
        // reached, exactly like the C baseline.
        let ngroups = (numgrps.wrapping_mul(ncpus) / remaining_ncpus).max(1);

        // C: WARN_ON_ONCE(ngroups > ncpus); see divergence note 1.
        if ngroups > ncpus {
            crate::pr_warn_once!("group_cpus: ngroups > ncpus\n");
        }

        // SAFETY: `n < num_nodes` and the entry is valid.
        unsafe { (*node_groups.add(n as usize)).ncpus = ngroups };

        remaining_ncpus = remaining_ncpus.wrapping_sub(ncpus);
        numgrps = numgrps.wrapping_sub(ngroups);
    }
}

/// `alloc_nodes_groups()` (lib/group_cpus.c:228): distribute
/// `numgrps` over the active nodes of `nodemsk`, then allocate
/// per-node group counts.
///
/// # Safety
///
/// `node_to_cpumask` must point to an array of `nr_node_ids` valid
/// masks, `cpu_mask`/`nmsk` to valid masks, `nodemsk` to a valid
/// nodemask, `node_groups` to `nr_node_ids` valid zeroed entries.
#[cfg(CONFIG_SMP)]
unsafe fn alloc_nodes_groups(
    numgrps: u32,
    node_to_cpumask: *const bindings::cpumask,
    cpu_mask: *const bindings::cpumask,
    nodemsk: *const bindings::nodemask_t,
    nmsk: *mut bindings::cpumask,
    node_groups: *mut NodeGroups,
) {
    let mut numcpus: u32 = 0;
    // SAFETY: `nr_node_ids` is a valid global provided by the kernel.
    let nr_ids = unsafe { bindings::nr_node_ids } as u32;

    for n in 0..nr_ids {
        // SAFETY: `n < nr_node_ids` and the entry is valid.
        unsafe {
            (*node_groups.add(n as usize)).id = n;
            (*node_groups.add(n as usize)).ncpus = c_uint::MAX;
        }
    }

    // SAFETY: the helper wraps first_node(*nodemsk); it returns
    // MAX_NUMNODES when no node is set.
    let mut n = unsafe { bindings::first_node(nodemsk) };
    while n < bindings::MAX_NUMNODES {
        // SAFETY: `n < MAX_NUMNODES`; all pointers are valid.
        let ncpus = unsafe {
            bindings::cpumask_and(nmsk, cpu_mask, node_to_cpumask.add(n as usize));
            bindings::cpumask_weight(nmsk)
        };

        if ncpus != 0 {
            numcpus += ncpus;
            // SAFETY: `n < MAX_NUMNODES` and the entry is valid.
            unsafe { (*node_groups.add(n as usize)).ncpus = ncpus };
        }

        // SAFETY: the helper wraps next_node(*nodemsk).
        n = unsafe { bindings::next_node(n as c_int, nodemsk) };
    }

    // SAFETY: all arguments were validated above.
    unsafe { alloc_groups_to_nodes(numcpus.min(numgrps), numcpus, node_groups, nr_ids) };
}

/// `assign_cpus_to_groups()` (lib/group_cpus.c:258): spread the CPUs
/// of one node over its allocated groups, compensating rounding errors.
///
/// # Safety
///
/// `nmsk`/`masks` must point to valid masks (masks: `last_grp`
/// elements), `nv` to a valid `NodeGroups` entry, `curgrp` to a
/// valid counter below `last_grp`.
#[cfg(CONFIG_SMP)]
unsafe fn assign_cpus_to_groups(
    ncpus: u32,
    nmsk: *mut bindings::cpumask,
    nv: *const NodeGroups,
    masks: *mut bindings::cpumask,
    curgrp: *mut u32,
    last_grp: u32,
) {
    // SAFETY: `nv` points to a valid entry; the field aliases `ngroups`.
    let ngroups = unsafe { (*nv).ncpus };
    // Account for rounding errors
    let mut extra_grps = ncpus - ngroups * (ncpus / ngroups);

    // Spread allocated groups on CPUs of the current node
    let mut v: u32 = 0;
    while v < ngroups {
        let mut cpus_per_grp = ncpus / ngroups;

        // Account for extra groups to compensate rounding errors
        if extra_grps != 0 {
            cpus_per_grp += 1;
            extra_grps -= 1;
        }

        // wrapping has to be considered given 'startgrp' may start anywhere
        // SAFETY: `curgrp` points to a valid counter; the masks are valid.
        unsafe {
            if *curgrp >= last_grp {
                *curgrp = 0;
            }
            grp_spread_init_one(masks.add(*curgrp as usize), nmsk, cpus_per_grp);
            *curgrp += 1;
        }
        v += 1;
    }
}

/// `alloc_cluster_groups()` (lib/group_cpus.c:289): when the node has
/// clusters, allocate one group set per cluster instead of per node.
///
/// Returns the number of clusters, or 0 when the node has no clusters
/// or allocation fails.
///
/// # Safety
///
/// `node_cpumask`/`msk` must point to valid masks; `clusters_ptr`
/// and `cluster_groups_ptr` to valid out-pointers (set only on
/// success).
#[cfg(CONFIG_SMP)]
unsafe fn alloc_cluster_groups(
    ncpus: u32,
    ngroups: u32,
    node_cpumask: *const bindings::cpumask,
    msk: *mut bindings::cpumask,
    clusters_ptr: *mut *mut *const bindings::cpumask,
    cluster_groups_ptr: *mut *mut NodeGroups,
) -> c_int {
    let mut ncluster: u32 = 0;

    // SAFETY: both masks are valid.
    unsafe { bindings::cpumask_copy(msk, node_cpumask) };

    // Probe how many clusters in this node.
    loop {
        // SAFETY: `msk` is valid.
        let cpu = unsafe { bindings::cpumask_first(msk) };
        if cpu >= crate::cpu::nr_cpu_ids() {
            break;
        }

        // SAFETY: `cpu < nr_cpu_ids` was just checked.
        let cluster_mask = unsafe { bindings::topology_cluster_cpumask(cpu as c_int) };
        // SAFETY: `cluster_mask` points to a static per-CPU cluster mask.
        // cast_mut: the existing helper takes a non-const pointer but only
        // reads (cpumask_weight).
        if unsafe { bindings::cpumask_weight(cluster_mask.cast_mut()) } == 0 {
            return 0;
        }
        // Clean out CPUs on the same cluster.
        // SAFETY: both masks are valid.
        unsafe { bindings::cpumask_andnot(msk, msk, cluster_mask) };
        ncluster += 1;
    }

    // If ngroups < ncluster, cross cluster is inevitable, skip.
    if ncluster == 0 || ncluster > ngroups {
        return 0;
    }

    // Allocate memory based on cluster number.
    // SAFETY: the helper wraps kcalloc; the element size matches the C
    // baseline's kzalloc_objs(*clusters, ncluster).
    let clusters = unsafe {
        bindings::group_cpus_kcalloc(
            ncluster as usize,
            size_of::<*const bindings::cpumask>(),
            crate::alloc::flags::GFP_KERNEL.as_raw(),
        )
    } as *mut *const bindings::cpumask;
    if clusters.is_null() {
        return 0;
    }
    // SAFETY: same rationale as the clusters allocation.
    let cluster_groups = unsafe {
        bindings::group_cpus_kcalloc(
            ncluster as usize,
            size_of::<NodeGroups>(),
            crate::alloc::flags::GFP_KERNEL.as_raw(),
        )
    } as *mut NodeGroups;
    if cluster_groups.is_null() {
        // SAFETY: `clusters` is the pointer just allocated above.
        unsafe { bindings::kfree(clusters.cast()) };
        return 0;
    }

    // Filling cluster info for later process.
    // SAFETY: `msk` is valid.
    unsafe { bindings::cpumask_copy(msk, node_cpumask) };
    for n in 0..ncluster {
        // SAFETY: `msk` is valid.
        let cpu = unsafe { bindings::cpumask_first(msk) };
        // SAFETY: `cpu < nr_cpu_ids` holds because the probe above
        // found exactly `ncluster` cluster CPUs in this mask.
        let cluster_mask = unsafe { bindings::topology_cluster_cpumask(cpu as c_int) };
        // SAFETY: both masks are valid.
        let nc = unsafe { bindings::cpumask_weight_and(cluster_mask, node_cpumask) };
        // SAFETY: `n < ncluster` and both arrays have `ncluster`
        // entries; `msk` is valid.
        unsafe {
            *clusters.add(n as usize) = cluster_mask;
            (*cluster_groups.add(n as usize)).id = n;
            (*cluster_groups.add(n as usize)).ncpus = nc;
            bindings::cpumask_andnot(msk, msk, cluster_mask);
        }
    }

    // SAFETY: the arrays have `ncluster` valid entries; the caller's
    // invariant is the same the C baseline relies on.
    unsafe { alloc_groups_to_nodes(ngroups, ncpus, cluster_groups, ncluster) };

    // SAFETY: both out-pointers are valid and only written on success.
    unsafe {
        *clusters_ptr = clusters;
        *cluster_groups_ptr = cluster_groups;
    }
    ncluster as c_int
}

/// `__try_group_cluster_cpus()` (lib/group_cpus.c:359): try grouping
/// CPUs for cluster locality within a NUMA node.
///
/// Returns true on success.
///
/// # Safety
///
/// `node_cpumask`/`masks` must point to valid masks (masks:
/// `last_grp` elements), `curgrp` to a valid counter.
#[cfg(CONFIG_SMP)]
unsafe fn try_group_cluster_cpus(
    ncpus: u32,
    ngroups: u32,
    node_cpumask: *mut bindings::cpumask,
    masks: *mut bindings::cpumask,
    curgrp: *mut u32,
    last_grp: u32,
) -> bool {
    let mut ret = false;

    let nmsk = match CpumaskVar::new_zero(crate::alloc::flags::GFP_KERNEL) {
        Ok(mask) => mask,
        Err(_) => return ret,
    };

    let mut clusters: *mut *const bindings::cpumask = ptr::null_mut();
    let mut cluster_groups: *mut NodeGroups = ptr::null_mut();

    // SAFETY: `node_cpumask` is valid; the out-pointers are valid locals.
    let ncluster = unsafe {
        alloc_cluster_groups(
            ncpus,
            ngroups,
            node_cpumask,
            nmsk.as_raw(),
            &raw mut clusters,
            &raw mut cluster_groups,
        )
    };

    if ncluster == 0 {
        return ret;
    }

    for i in 0..ncluster as usize {
        // SAFETY: `i < ncluster` and both arrays have `ncluster` entries.
        let nv = unsafe { &*cluster_groups.add(i) };
        let nv_id = nv.id;

        // Get the cpus on this cluster.
        // SAFETY: the masks and the cluster pointer are valid.
        let nc = unsafe {
            bindings::cpumask_and(nmsk.as_raw(), node_cpumask, *clusters.add(nv_id as usize));
            bindings::cpumask_weight(nmsk.as_raw())
        };
        if nc == 0 {
            continue;
        }

        // C: WARN_ON_ONCE(nv->ngroups > nc); see divergence note 1.
        if nv.ncpus > nc {
            crate::pr_warn_once!("group_cpus: ngroups > ncpus\n");
        }

        // SAFETY: `nmsk` is valid; `nv` and `masks` are valid.
        unsafe { assign_cpus_to_groups(nc, nmsk.as_raw(), nv, masks, curgrp, last_grp) };
    }

    ret = true;
    // SAFETY: both pointers were allocated above and are owned here.
    unsafe {
        bindings::kfree(cluster_groups.cast());
        bindings::kfree(clusters.cast());
    }
    ret
}

/// `__group_cpus_evenly()` (lib/group_cpus.c:404): spread the CPUs in
/// `cpu_mask` over `numgrps` groups starting at `startgrp`.
///
/// Returns the number of assigned groups, or a negative errno.
///
/// # Safety
///
/// `node_to_cpumask` must point to an array of `nr_node_ids` valid
/// masks; `cpu_mask`/`nmsk` to valid masks; `masks` to
/// `numgrps` valid masks.
#[cfg(CONFIG_SMP)]
unsafe fn group_cpus_evenly_inner(
    startgrp: u32,
    numgrps: u32,
    node_to_cpumask: *const bindings::cpumask,
    cpu_mask: *const bindings::cpumask,
    nmsk: *mut bindings::cpumask,
    masks: *mut bindings::cpumask,
) -> c_int {
    let mut done: u32 = 0;
    let last_grp = numgrps;
    let mut curgrp = startgrp;
    // SAFETY: zeroed storage is a valid nodemask value (NODE_MASK_NONE).
    let mut nodemsk: bindings::nodemask_t = unsafe { core::mem::zeroed() };

    // SAFETY: `cpu_mask` is valid.  cast_mut: the existing cpumask
    // helper takes a non-const pointer but only reads (cpumask_empty).
    if unsafe { bindings::cpumask_empty(cpu_mask.cast_mut()) } {
        return 0;
    }

    // SAFETY: all pointers are valid.
    let nodes = unsafe { get_nodes_in_cpumask(node_to_cpumask, cpu_mask, &raw mut nodemsk) };

    // If the number of nodes in the mask is greater than or equal the
    // number of groups we just spread the groups across the nodes.
    if numgrps <= nodes as u32 {
        // SAFETY: the helper wraps first_node(&nodemsk).
        let mut n = unsafe { bindings::first_node(&raw const nodemsk) };
        while n < bindings::MAX_NUMNODES {
            // Ensure that only CPUs which are in both masks are set
            // SAFETY: `n < MAX_NUMNODES`; all pointers are valid.
            unsafe {
                bindings::cpumask_and(nmsk, cpu_mask, node_to_cpumask.add(n as usize));
                bindings::cpumask_or(masks.add(curgrp as usize), masks.add(curgrp as usize), nmsk);
            }
            curgrp += 1;
            if curgrp == last_grp {
                curgrp = 0;
            }
            // SAFETY: the helper wraps next_node(&nodemsk).
            n = unsafe { bindings::next_node(n as c_int, &raw const nodemsk) };
        }
        return numgrps as c_int;
    }

    // SAFETY: `nr_node_ids` is a valid global; the helper wraps kcalloc.
    let nr_ids = unsafe { bindings::nr_node_ids } as usize;
    let node_groups = unsafe {
        bindings::group_cpus_kcalloc(
            nr_ids,
            size_of::<NodeGroups>(),
            crate::alloc::flags::GFP_KERNEL.as_raw(),
        )
    } as *mut NodeGroups;
    if node_groups.is_null() {
        return crate::error::code::ENOMEM.to_errno();
    }

    // allocate group number for each node
    // SAFETY: all pointers are valid.
    unsafe {
        alloc_nodes_groups(
            numgrps,
            node_to_cpumask,
            cpu_mask,
            &raw const nodemsk,
            nmsk,
            node_groups,
        )
    };
    for i in 0..nr_ids as u32 {
        // SAFETY: `i < nr_node_ids` and the entry is valid.
        let nv = unsafe { &*node_groups.add(i as usize) };

        if nv.ncpus == c_uint::MAX {
            continue;
        }

        // Get the cpus on this node which are in the mask
        // SAFETY: `nv->id` is in range; all pointers are valid.
        let ncpus = unsafe {
            bindings::cpumask_and(nmsk, cpu_mask, node_to_cpumask.add(nv.id as usize));
            bindings::cpumask_weight(nmsk)
        };
        if ncpus == 0 {
            continue;
        }

        // C: WARN_ON_ONCE(nv->ngroups > ncpus); see divergence note 1.
        if nv.ncpus > ncpus {
            crate::pr_warn_once!("group_cpus: ngroups > ncpus\n");
        }

        // SAFETY: `nmsk` is valid, `masks` has `last_grp` elements.
        if unsafe {
            try_group_cluster_cpus(ncpus, nv.ncpus, nmsk, masks, &raw mut curgrp, last_grp)
        } {
            done += nv.ncpus;
            continue;
        }

        // SAFETY: same rationale as the cluster attempt.
        unsafe { assign_cpus_to_groups(ncpus, nmsk, nv, masks, &raw mut curgrp, last_grp) };
        done += nv.ncpus;
    }
    // SAFETY: `node_groups` was allocated above and is owned here.
    unsafe { bindings::kfree(node_groups.cast()) };
    done as c_int
}

/// `group_cpus_evenly()` (lib/group_cpus.c:488, CONFIG_SMP): two-stage
/// spread, present CPUs first, then the remaining possible CPUs.
///
/// # Safety
///
/// `nummasks` must point to a valid `unsigned int` for writing.
#[cfg(CONFIG_SMP)]
unsafe fn group_cpus_evenly_impl(numgrps: u32, nummasks: *mut c_uint) -> *mut bindings::cpumask {
    let mut curgrp: u32 = 0;
    let mut nr_others: u32 = 0;

    if numgrps == 0 {
        return ptr::null_mut();
    }

    let nmsk = match CpumaskVar::new_zero(crate::alloc::flags::GFP_KERNEL) {
        Ok(mask) => mask,
        Err(_) => return ptr::null_mut(),
    };
    let npresmsk = match CpumaskVar::new_zero(crate::alloc::flags::GFP_KERNEL) {
        Ok(mask) => mask,
        Err(_) => return ptr::null_mut(),
    };

    // SAFETY: see alloc_node_to_cpumask.
    let node_to_cpumask = unsafe { alloc_node_to_cpumask() };
    if node_to_cpumask.is_null() {
        return ptr::null_mut();
    }

    // SAFETY: the helper wraps kcalloc (the C baseline's kzalloc_objs).
    let masks = unsafe {
        bindings::group_cpus_kcalloc(
            numgrps as usize,
            size_of::<bindings::cpumask>(),
            crate::alloc::flags::GFP_KERNEL.as_raw(),
        )
    } as *mut bindings::cpumask;
    if masks.is_null() {
        // SAFETY: `node_to_cpumask` was allocated above.
        unsafe { free_node_to_cpumask(node_to_cpumask) };
        return ptr::null_mut();
    }

    // SAFETY: `node_to_cpumask` has `nr_node_ids` zeroed entries.
    unsafe { build_node_to_cpumask(node_to_cpumask) };

    // Make a local cache of 'cpu_present_mask', so the two stages spread
    // can observe consistent 'cpu_present_mask' without holding the CPU
    // hotplug lock; same comment as the C baseline (lib/group_cpus.c:516-527).
    // SAFETY: the helper returns cpu_present_mask through data_race().
    unsafe {
        bindings::cpumask_copy(npresmsk.as_raw(), bindings::data_race_cpu_present_mask());
    }

    // grouping present CPUs first
    // SAFETY: all pointers are valid.
    let ret = unsafe {
        group_cpus_evenly_inner(
            curgrp,
            numgrps,
            node_to_cpumask,
            npresmsk.as_raw(),
            nmsk.as_raw(),
            masks,
        )
    };
    if ret < 0 {
        // SAFETY: allocated above and owned here.
        unsafe { free_node_to_cpumask(node_to_cpumask) };
        unsafe { bindings::kfree(masks.cast()) };
        return ptr::null_mut();
    }
    let nr_present = ret as u32;

    // Allocate non present CPUs starting from the next group to be
    // handled. If the grouping of present CPUs already exhausted the
    // group space, assign the non present CPUs to the already allocated
    // out groups.
    if nr_present >= numgrps {
        curgrp = 0;
    } else {
        curgrp = nr_present;
    }
    // SAFETY: both masks are valid.
    unsafe {
        bindings::cpumask_andnot(
            npresmsk.as_raw(),
            bindings::cpu_possible_mask(),
            npresmsk.as_raw(),
        );
    }
    // SAFETY: all pointers are valid.
    let ret = unsafe {
        group_cpus_evenly_inner(
            curgrp,
            numgrps,
            node_to_cpumask,
            npresmsk.as_raw(),
            nmsk.as_raw(),
            masks,
        )
    };
    if ret >= 0 {
        nr_others = ret as u32;
    }

    // SAFETY: allocated above and owned here.
    unsafe { free_node_to_cpumask(node_to_cpumask) };
    if ret < 0 {
        // SAFETY: allocated above and owned here.
        unsafe { bindings::kfree(masks.cast()) };
        return ptr::null_mut();
    }
    // SAFETY: `nummasks` is valid for writing per the safety contract.
    unsafe { *nummasks = nr_present.wrapping_add(nr_others).min(numgrps) };
    masks
}

/// `group_cpus_evenly()` (lib/group_cpus.c:568, !CONFIG_SMP): assign
/// all CPUs (cpu 0) to the 1st group only.
///
/// # Safety
///
/// `nummasks` must point to a valid `unsigned int` for writing.
#[cfg(not(CONFIG_SMP))]
unsafe fn group_cpus_evenly_impl(numgrps: u32, nummasks: *mut c_uint) -> *mut bindings::cpumask {
    if numgrps == 0 {
        return ptr::null_mut();
    }

    // SAFETY: the helper wraps kcalloc (the C baseline's kzalloc_objs).
    let masks = unsafe {
        bindings::group_cpus_kcalloc(
            numgrps as usize,
            size_of::<bindings::cpumask>(),
            crate::alloc::flags::GFP_KERNEL.as_raw(),
        )
    } as *mut bindings::cpumask;
    if masks.is_null() {
        return ptr::null_mut();
    }

    // assign all CPUs(cpu 0) to the 1st group only
    // SAFETY: `masks[0]` is valid and `cpu_possible_mask` is a valid
    // static global mask.
    unsafe { bindings::cpumask_copy(masks, bindings::cpu_possible_mask()) };
    // SAFETY: `nummasks` is valid for writing per the safety contract.
    unsafe { *nummasks = 1 };
    masks
}

/// `group_cpus_evenly()` (lib/group_cpus.c:488): group all CPUs evenly
/// per NUMA/CPU locality, transitional `_rs` symbol called by the
/// CONFIG_RUST forwarder in lib/group_cpus.c.
///
/// # Safety
///
/// `nummasks` must point to a valid `unsigned int` for writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn group_cpus_evenly_rs(
    numgrps: c_uint,
    nummasks: *mut c_uint,
) -> *mut bindings::cpumask {
    // SAFETY: the contract is passed through from the C caller.
    unsafe { group_cpus_evenly_impl(numgrps, nummasks) }
}
