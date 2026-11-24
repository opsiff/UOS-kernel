// SPDX-License-Identifier: GPL-2.0

#include <linux/mempool.h>
#include <linux/slab.h>

/*
 * Wrappers for the macro-based slab/mempool API of lib/sg_pool.c, the
 * CONFIG_RUST=y counterpart of the fallback copy in lib/sg_pool.c.  The
 * pointers are passed through as void * so no struct kmem_cache /
 * mempool_t layout enters the bindings (the fault_inject_usercopy shape).
 */

__rust_helper void *rust_helper_sg_kmem_cache_create(const char *name,
	unsigned int size, unsigned int align, slab_flags_t flags)
{
	return kmem_cache_create(name, size, align, flags, NULL);
}

__rust_helper void rust_helper_sg_kmem_cache_destroy(void *s)
{
	kmem_cache_destroy(s);
}

__rust_helper void *rust_helper_sg_mempool_create_slab_pool(int min_nr, void *kc)
{
	return mempool_create_slab_pool(min_nr, kc);
}

__rust_helper void *rust_helper_sg_mempool_alloc(void *pool, gfp_t gfp_mask)
{
	return mempool_alloc(pool, gfp_mask);
}

__rust_helper void rust_helper_sg_mempool_free(void *element, void *pool)
{
	mempool_free(element, pool);
}

__rust_helper void rust_helper_sg_mempool_destroy(void *pool)
{
	mempool_destroy(pool);
}
