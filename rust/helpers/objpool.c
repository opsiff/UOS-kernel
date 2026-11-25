// SPDX-License-Identifier: GPL-2.0

/*
 * Helpers for the Rust objpool implementation (rust/kernel/objpool.rs).
 * The wrapped C items are static inline functions or macros, which bindgen
 * ignores or cannot turn into callable functions.  All helpers are
 * unconditional: objpool.o is a core library object with no Kconfig gate.
 */

#include <linux/cpumask.h>
#include <linux/objpool.h>
#include <linux/slab.h>
#include <linux/topology.h>
#include <linux/vmalloc.h>

__rust_helper unsigned int rust_helper_objpool_nr_cpu_ids(void)
{
	return nr_cpu_ids;
}

__rust_helper unsigned int rust_helper_objpool_num_possible_cpus(void)
{
	return num_possible_cpus();
}

__rust_helper bool rust_helper_objpool_cpu_possible(int cpu)
{
	return cpu_possible(cpu);
}

__rust_helper int rust_helper_objpool_cpu_to_node(int cpu)
{
	return cpu_to_node(cpu);
}

__rust_helper void *__must_check __alloc_size(1)
rust_helper_objpool_kmalloc_node(size_t size, gfp_t flags, int node)
{
	return kmalloc_node(size, flags, node);
}

__rust_helper void *__must_check __alloc_size(1)
rust_helper_objpool_kzalloc(size_t size, gfp_t flags)
{
	return kzalloc(size, flags);
}

__rust_helper void *__must_check __alloc_size(1)
rust_helper_objpool_vmalloc_node(size_t size, gfp_t flags, int node)
{
	return __vmalloc_node(size, sizeof(void *), flags, node,
			  __builtin_return_address(0));
}

__rust_helper void *rust_helper_objpool_pop(struct objpool_head *pool)
{
	return objpool_pop(pool);
}
