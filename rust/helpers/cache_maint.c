// SPDX-License-Identifier: GPL-2.0

/*
 * Helpers for the cache coherency maintenance framework.
 *
 * The framework list and the reader/writer lock are file-static in the
 * baseline lib/cache_maint.c.  With CONFIG_RUST=y their storage lives here
 * and the Rust implementation reaches them through the two pointer
 * accessors below.  With CONFIG_RUST=n this file is not built and
 * lib/cache_maint.c's own #else branch keeps its static copies.
 *
 * The two accessors are deliberately not __rust_helper (__always_inline):
 * they return the address of the file-static framework objects above, and
 * clang rejects an always_inline (extern-linkage inline) function that
 * references an internal-linkage object with -Werror,-Wstatic-in-inline
 * (M1 failure on .100, clang-21, same shape as rust/helpers/interval_tree.c
 * and rust/helpers/fault_inject_usercopy.c).  They stay out-of-line calls,
 * which the cache_maint entry points accept.
 *
 * The five wrapped C items below are static inline functions or macros,
 * which bindgen ignores or cannot turn into callable functions (the
 * rust/helpers/lwq.c convention): kzalloc is a macro over kzalloc_noprof,
 * and kref_init/kref_put/list_add/list_del are static inline.  The
 * generated helper bindings are reachable without the rust_helper_ prefix
 * (rust/Makefile link_name sed).
 */

#include <linux/cache_coherency.h>
#include <linux/rwsem.h>
#include <linux/slab.h>

static LIST_HEAD(cache_ops_instance_list);
static DECLARE_RWSEM(cache_ops_instance_list_lock);

struct list_head *rust_helper_cache_maint_list_head(void)
{
	return &cache_ops_instance_list;
}

struct rw_semaphore *rust_helper_cache_maint_list_lock(void)
{
	return &cache_ops_instance_list_lock;
}

__rust_helper void *rust_helper_kzalloc(size_t size, gfp_t flags)
{
	return kzalloc(size, flags);
}

__rust_helper void rust_helper_kref_init(struct kref *kref)
{
	kref_init(kref);
}

__rust_helper int rust_helper_kref_put(struct kref *kref,
				       void (*release)(struct kref *kref))
{
	return kref_put(kref, release);
}

__rust_helper void rust_helper_list_add(struct list_head *new,
					struct list_head *head)
{
	list_add(new, head);
}

__rust_helper void rust_helper_list_del(struct list_head *entry)
{
	list_del(entry);
}
