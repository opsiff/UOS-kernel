/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Model of the slab pieces efi.c uses. KMALLOC_MAX_SIZE is the x86_64
 * value (MAX_PAGE_ORDER 10 plus PAGE_SHIFT 12), the same value the Rust
 * harness passes as kmalloc_max.
 */
#ifndef _MODEL_LINUX_SLAB_H
#define _MODEL_LINUX_SLAB_H

#include <stddef.h>
#include <stdlib.h>

#define GFP_KERNEL 0

#define KMALLOC_SHIFT_MAX (10 + 12)
#define KMALLOC_MAX_SIZE (1UL << KMALLOC_SHIFT_MAX)

static inline void *kmalloc(size_t size, int flags)
{
	(void)flags;
	return malloc(size);
}

static inline void *kzalloc(size_t size, int flags)
{
	(void)flags;
	return calloc(1, size);
}

#define kzalloc_obj(t) kzalloc(sizeof(t), GFP_KERNEL)

static inline void *kcalloc(size_t n, size_t size, int flags)
{
	(void)flags;
	return calloc(n, size);
}

static inline void kfree(void *p)
{
	free(p);
}

#endif
