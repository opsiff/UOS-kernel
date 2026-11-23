// SPDX-License-Identifier: GPL-2.0

/*
 * pde_make_permanent() is a static inline in the private fs/proc/internal.h,
 * and struct proc_dir_entry lives there too. The struct carries
 * __randomize_layout, so it must never be laid out on the Rust side; it is
 * opaque already (forward declaration here, --blocklist-type '.*' in the
 * helpers bindgen run). The private header is pulled in only for the real
 * compile: the helpers bindgen run needs nothing but the prototype below to
 * emit bindings::pde_make_permanent(), and feeding it the private header
 * would be needless surface. The public impl_proc_make_permanent() is not
 * usable from Rust either: its declaration sits behind CONFIG_PROC_FS &&
 * !MODULE (include/linux/proc_fs.h) while every bindgen translation unit
 * compiles with -DMODULE (rust/Makefile).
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
