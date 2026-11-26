// SPDX-License-Identifier: GPL-2.0

/*
 * Helpers for the Rust percpu_ref implementation
 * (rust/kernel/percpu_refcount.rs).  The wrapped C items are macros or
 * arch-dependent static inlines, which bindgen ignores or cannot turn into
 * callable functions.  All helpers are unconditional: lib/percpu-refcount.o
 * is a core library object with no Kconfig gate.
 */

#include <linux/cpumask.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/percpu-refcount.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/wait.h>

__rust_helper void *__must_check __alloc_size(1)
rust_helper_percpu_ref_alloc_percpu(size_t size, size_t align, gfp_t gfp)
{
	return __alloc_percpu_gfp(size, align, gfp);
}

__rust_helper void rust_helper_percpu_ref_free_percpu(void __percpu *ptr)
{
	free_percpu(ptr);
}

__rust_helper void *rust_helper_percpu_ref_per_cpu_ptr(void __percpu *ptr,
						       int cpu)
{
	return per_cpu_ptr(ptr, cpu);
}

__rust_helper unsigned int rust_helper_percpu_ref_nr_cpu_ids(void)
{
	return nr_cpu_ids;
}

__rust_helper bool rust_helper_percpu_ref_cpu_possible(int cpu)
{
	return cpu_possible(cpu);
}

__rust_helper void rust_helper_percpu_ref_this_cpu_add(unsigned long __percpu *ptr,
						       unsigned long val)
{
	this_cpu_add(*ptr, val);
}

__rust_helper void rust_helper_percpu_ref_this_cpu_sub(unsigned long __percpu *ptr,
						       unsigned long val)
{
	this_cpu_sub(*ptr, val);
}

__rust_helper void rust_helper_percpu_ref_call_rcu_hurry(struct rcu_head *head,
							 rcu_callback_t func)
{
	call_rcu_hurry(head, func);
}

__rust_helper void rust_helper_percpu_ref_wake_up_all(wait_queue_head_t *wq_head)
{
	wake_up_all(wq_head);
}

__rust_helper void rust_helper_percpu_ref_schedule(void)
{
	schedule();
}

__rust_helper void *__must_check __alloc_size(1)
rust_helper_percpu_ref_kzalloc(size_t size, gfp_t gfp)
{
	return kzalloc(size, gfp);
}

__rust_helper void rust_helper_percpu_ref_kfree(void *ptr)
{
	kfree(ptr);
}

__rust_helper long rust_helper_percpu_ref_atomic_long_read(const atomic_long_t *v)
{
	return atomic_long_read(v);
}

__rust_helper void rust_helper_percpu_ref_atomic_long_set(atomic_long_t *v, long i)
{
	atomic_long_set(v, i);
}

__rust_helper void rust_helper_percpu_ref_atomic_long_add(long i, atomic_long_t *v)
{
	atomic_long_add(i, v);
}

__rust_helper bool rust_helper_percpu_ref_atomic_long_sub_and_test(long i,
								  atomic_long_t *v)
{
	return atomic_long_sub_and_test(i, v);
}

__rust_helper void rust_helper_percpu_ref_smp_store_release(unsigned long *p,
							    unsigned long v)
{
	/*
	 * Release store: paired with the READ_ONCE() in __ref_is_percpu(),
	 * which publishes the percpu-mode counters zeroed above.
	 */
	smp_store_release(p, v);
}

__rust_helper bool rust_helper_percpu_ref_WARN_ON_ONCE(bool cond)
{
	return WARN_ON_ONCE(cond);
}

__rust_helper void rust_helper_percpu_ref_mem_dump_obj(const void *object)
{
	/* mem_dump_obj() takes a non-const pointer; keep the const surface. */
	mem_dump_obj((void *)object);
}
