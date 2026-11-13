// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/sys/fs shared sysctls
 *
 * These sysctls are shared between different filesystems.
 */
#include <linux/init.h>
#include <linux/sysctl.h>

#ifdef CONFIG_RUST

/*
 * fs/sysctls.rs owns the two entries and the early_initcall that registers
 * them. This file builds to an empty object on purpose, so that the unit is
 * registered exactly once; the C table below is used when CONFIG_RUST=n.
 */

#else /* !CONFIG_RUST */

static const struct ctl_table fs_shared_sysctls[] = {
	{
		.procname	= "overflowuid",
		.data		= &fs_overflowuid,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_MAXOLDUID,
	},
	{
		.procname	= "overflowgid",
		.data		= &fs_overflowgid,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_MAXOLDUID,
	},
};

static int __init init_fs_sysctls(void)
{
	register_sysctl_init("fs", fs_shared_sysctls);
	return 0;
}

early_initcall(init_fs_sysctls);

#endif /* CONFIG_RUST */
