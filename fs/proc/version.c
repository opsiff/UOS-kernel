// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/utsname.h>
#include "internal.h"

#ifdef CONFIG_RUST

/*
 * fs/proc/version_rust.rs owns /proc/version when CONFIG_RUST=y: it creates
 * the same single-open file, prints the same banner line through
 * linux_proc_banner and marks the entry permanent, so the C show/init pair
 * below is compiled only for CONFIG_RUST=n and the file is registered exactly
 * once. This file builds to an empty object on purpose in that configuration.
 */

#else /* !CONFIG_RUST */

static int version_proc_show(struct seq_file *m, void *v)
{
	seq_printf(m, linux_proc_banner,
		utsname()->sysname,
		utsname()->release,
		utsname()->version);
	return 0;
}

static int __init proc_version_init(void)
{
	struct proc_dir_entry *pde;

	pde = proc_create_single("version", 0, NULL, version_proc_show);
	pde_make_permanent(pde);
	return 0;
}
fs_initcall(proc_version_init);

#endif /* CONFIG_RUST */
