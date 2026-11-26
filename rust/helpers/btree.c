// SPDX-License-Identifier: GPL-2.0

#include <linux/mempool.h>
#include <linux/slab.h>

/*
 * Wrappers for the macro-based slab/mempool API of lib/btree.c, the
 * CONFIG_RUST=y counterpart of the fallback copy in lib/btree.c.  The
 * pointers are passed through as void * so the Rust side never touches the
 * struct kmem_cache / mempool_t layouts (the fault_inject_usercopy shape).
 */

__rust_helper void *rust_helper_btree_kmem_cache_create(const char *name,
	unsigned int size, unsigned int align, slab_flags_t flags)
{
	return kmem_cache_create(name, size, align, flags, NULL);
}

__rust_helper void rust_helper_btree_kmem_cache_destroy(void *s)
{
	kmem_cache_destroy(s);
}

__rust_helper void *rust_helper_btree_kmem_cache_alloc(void *cachep, gfp_t flags)
{
	return kmem_cache_alloc(cachep, flags);
}

__rust_helper void rust_helper_btree_kmem_cache_free(void *cachep, void *objp)
{
	kmem_cache_free(cachep, objp);
}

__rust_helper void *rust_helper_btree_mempool_create(int min_nr,
	mempool_alloc_t alloc_fn, mempool_free_t free_fn, void *pool_data)
{
	return mempool_create(min_nr, alloc_fn, free_fn, pool_data);
}

__rust_helper void *rust_helper_btree_mempool_alloc(void *pool, gfp_t gfp_mask)
{
	return mempool_alloc(pool, gfp_mask);
}

__rust_helper void rust_helper_btree_mempool_free(void *element, void *pool)
{
	mempool_free(element, pool);
}

__rust_helper void rust_helper_btree_mempool_destroy(void *pool)
{
	mempool_destroy(pool);
}
