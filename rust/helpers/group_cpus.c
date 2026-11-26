// SPDX-License-Identifier: GPL-2.0

#include <linux/group_cpus.h>
#include <linux/nodemask.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/topology.h>

/*
 * The file-private `struct node_groups` of lib/group_cpus.c cannot cross
 * the FFI boundary directly, so the Rust side keeps a layout-compatible
 * `#[repr(C)]` copy in rust/kernel/group_cpus.rs.  The sort lives here
 * because the heapsort tie behavior of lib/sort.c must stay bit-identical
 * between the two states, and the C comparator cannot be expressed as a
 * plain Rust closure through the bindgen function-pointer surface without
 * a trampoline.  The comparator is the same `ncpus_cmp_func()` the C
 * baseline uses (lib/group_cpus.c:107): unsigned subtraction, so the
 * UINT_MAX sentinel entries sort first, exactly like the C side.
 */
struct group_cpus_node_groups {
	unsigned int id;
	union {
		unsigned int ngroups;
		unsigned int ncpus;
	};
};

static int group_cpus_ncpus_cmp(const void *l, const void *r)
{
	const struct group_cpus_node_groups *ln = l;
	const struct group_cpus_node_groups *rn = r;

	return ln->ncpus - rn->ncpus;
}

/*
 * Deliberately not __rust_helper (__always_inline): this function passes
 * the address of the file-static comparator above, and clang rejects an
 * always_inline function that references an internal-linkage object with
 * -Werror,-Wstatic-in-inline (the same shape rust/helpers/interval_tree.c
 * and rust/helpers/fault_inject_usercopy.c use).  It stays an out-of-line
 * call, which the node bookkeeping path accepts.
 */
void rust_helper_group_cpus_sort_node_groups(void *base, size_t num)
{
	sort(base, num, sizeof(struct group_cpus_node_groups),
	     group_cpus_ncpus_cmp, NULL);
}

/*
 * kzalloc_objs() and kzalloc() are macros over kzalloc_noprof, invisible
 * to bindgen; kcalloc() is the same allocation the C baseline's
 * kzalloc_objs() expands to, including the overflow check.
 */
__rust_helper void *rust_helper_group_cpus_kcalloc(size_t n, size_t size, gfp_t flags)
{
	return kcalloc(n, size, flags);
}

/*
 * The cpumask iteration and set operations below are static inline in
 * include/linux/cpumask.h, so no C object instantiates them and bindgen
 * does not emit callable symbols.
 */
__rust_helper unsigned int rust_helper_cpumask_first(const struct cpumask *srcp)
{
	return cpumask_first(srcp);
}

__rust_helper unsigned int rust_helper_cpumask_next(int n, const struct cpumask *srcp)
{
	return cpumask_next(n, srcp);
}

__rust_helper bool rust_helper_cpumask_test_and_clear_cpu(int cpu, struct cpumask *srcp)
{
	return cpumask_test_and_clear_cpu(cpu, srcp);
}

__rust_helper bool rust_helper_cpumask_and(struct cpumask *dstp,
					   const struct cpumask *src1p,
					   const struct cpumask *src2p)
{
	return cpumask_and(dstp, src1p, src2p);
}

__rust_helper void rust_helper_cpumask_or(struct cpumask *dstp,
					  const struct cpumask *src1p,
					  const struct cpumask *src2p)
{
	cpumask_or(dstp, src1p, src2p);
}

__rust_helper bool rust_helper_cpumask_andnot(struct cpumask *dstp,
					      const struct cpumask *src1p,
					      const struct cpumask *src2p)
{
	return cpumask_andnot(dstp, src1p, src2p);
}

__rust_helper bool rust_helper_cpumask_intersects(const struct cpumask *src1p,
						  const struct cpumask *src2p)
{
	return cpumask_intersects(src1p, src2p);
}

__rust_helper unsigned int rust_helper_cpumask_weight_and(const struct cpumask *src1p,
							  const struct cpumask *src2p)
{
	return cpumask_weight_and(src1p, src2p);
}

/* Per-arch macros/static inlines, same bindgen-blindness rationale. */
__rust_helper const struct cpumask *rust_helper_topology_sibling_cpumask(int cpu)
{
	return topology_sibling_cpumask(cpu);
}

__rust_helper const struct cpumask *rust_helper_topology_cluster_cpumask(int cpu)
{
	return topology_cluster_cpumask(cpu);
}

__rust_helper int rust_helper_cpu_to_node(int cpu)
{
	return cpu_to_node(cpu);
}

/* nodemask_t bit operations, static inline in include/linux/nodemask.h. */
__rust_helper void rust_helper_node_set(int node, nodemask_t *dstp)
{
	node_set(node, *dstp);
}

__rust_helper unsigned int rust_helper_first_node(const nodemask_t *mask)
{
	return first_node(*mask);
}

__rust_helper unsigned int rust_helper_next_node(int node, const nodemask_t *mask)
{
	return next_node(node, *mask);
}

__rust_helper unsigned int rust_helper_first_possible_node(void)
{
	return first_node(node_possible_map);
}

__rust_helper unsigned int rust_helper_next_possible_node(int node)
{
	return next_node(node, node_possible_map);
}

/*
 * The two-stage spread reads cpu_present_mask through data_race() so the
 * consistent copy made up front cannot trigger KCSAN reports; return the
 * pointer through the same instrumentation the C baseline uses.
 */
__rust_helper const struct cpumask *rust_helper_cpu_possible_mask(void)
{
	return cpu_possible_mask;
}

__rust_helper const struct cpumask *rust_helper_data_race_cpu_present_mask(void)
{
	/* data_race: the copy is made once up front, see the caller comment. */
	return data_race(cpu_present_mask);
}
