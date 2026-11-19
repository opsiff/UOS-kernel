// SPDX-License-Identifier: GPL-2.0

/*
 * Helpers for the Rust lwq implementation (rust/kernel/lwq.rs) and its
 * boot-time test (rust/kernel/lwq_test.rs).  The wrapped C items are static
 * inline functions or macros, which bindgen ignores or cannot turn into
 * callable functions.  All helpers are unconditional: the test-only ones
 * cost a few bytes in the CONFIG_RUST=y, CONFIG_LWQ_TEST=n build and keep
 * the generated helper bindings independent of the test config.
 */

#include <linux/err.h>
#include <linux/kthread.h>
#include <linux/lwq.h>
#include <linux/slab.h>
#include <linux/wait_bit.h>

__rust_helper bool rust_helper_lwq_empty(struct lwq *q)
{
	return lwq_empty(q);
}

__rust_helper void rust_helper_lwq_store_ready_release(struct lwq *q,
							struct llist_node *n)
{
	/* pairs with the acquire load in lwq_empty() */
	smp_store_release(&q->ready, n);
}

__rust_helper bool rust_helper_llist_empty(const struct llist_head *head)
{
	return llist_empty(head);
}

__rust_helper struct llist_node *rust_helper_llist_next(struct llist_node *node)
{
	return llist_next(node);
}

__rust_helper struct llist_node *rust_helper_llist_del_all(struct llist_head *head)
{
	return llist_del_all(head);
}

__rust_helper struct lwq *rust_helper_lwq_alloc(gfp_t flags)
{
	struct lwq *q = kmalloc(sizeof(*q), flags);

	if (q)
		lwq_init(q);
	return q;
}

__rust_helper void rust_helper_lwq_free(struct lwq *q)
{
	kfree(q);
}

__rust_helper bool rust_helper_lwq_enqueue(struct lwq_node *n, struct lwq *q)
{
	return lwq_enqueue(n, q);
}

__rust_helper bool rust_helper_lwq_enqueue_batch(struct llist_node *n, struct lwq *q)
{
	return lwq_enqueue_batch(n, q);
}

__rust_helper bool rust_helper_lwq_is_err_or_null(const void *ptr)
{
	return IS_ERR_OR_NULL(ptr);
}

__rust_helper struct task_struct *rust_helper_kthread_run_name(
		int (*threadfn)(void *data), void *data, const char *name)
{
	return kthread_run(threadfn, data, "%s", name);
}

__rust_helper void rust_helper_wake_up_var(void *var)
{
	wake_up_var(var);
}

__rust_helper void rust_helper_wait_var_event_cond(struct lwq *var,
						    bool (*cond)(void *data),
						    void *data)
{
	wait_var_event(var, cond(data));
}
