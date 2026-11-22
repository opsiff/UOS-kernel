// SPDX-License-Identifier: GPL-2.0

/*
 * pde_make_permanent() is a static inline in the private fs/proc/internal.h,
 * and struct proc_dir_entry lives there too (it carries __randomize_layout,
 * which is why bindgen keeps the type opaque). The private header is pulled
 * in only for the real compile: the helpers bindgen run needs nothing but
 * the prototype below to emit bindings::pde_make_permanent(), and feeding
 * it the private header would be needless surface. The forward declaration
 * matches the opaque proc_dir_entry the main bindings already emit.
 */

#ifdef __BINDGEN__

struct proc_dir_entry;

__rust_helper void rust_helper_pde_make_permanent(struct proc_dir_entry *pde);

#else /* !__BINDGEN__ */

#include "../../fs/proc/internal.h"

__rust_helper void rust_helper_pde_make_permanent(struct proc_dir_entry *pde)
{
	pde_make_permanent(pde);
}

#endif /* __BINDGEN__ */
