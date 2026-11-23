/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_SLAB_H
#define _LINUX_SLAB_H

/* kmalloc_obj() from linux/slab.h: one object, GFP_KERNEL. */
#define kmalloc_obj(type) ((type *)kmalloc(sizeof(type), GFP_KERNEL))

#define kcalloc(n, size, flags) calloc((n), (size))

#endif
