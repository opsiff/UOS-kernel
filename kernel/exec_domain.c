// SPDX-License-Identifier: GPL-2.0
/*
 * Handling of different ABIs (personalities).
 *
 * We group personalities into execution domains which have their
 * own handlers for kernel entry points, signal mapping, etc...
 *
 * 2001-05-06	Complete rewrite,  Christoph Hellwig (hch@infradead.org)
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kmod.h>
#include <linux/module.h>
#include <linux/personality.h>
#include <linux/proc_fs.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/syscalls.h>
#include <linux/sysctl.h>
#include <linux/types.h>

#ifdef CONFIG_PROC_FS

#ifdef CONFIG_RUST

/*
 * kernel/exec_domain.rs owns /proc/execdomains when CONFIG_RUST=y: it creates
 * the same single-open file and emits the same line, so the C show/init pair
 * below is compiled only for CONFIG_RUST=n and the file is registered once.
 *
 * The personality syscall further down stays in C in both configurations.
 * Syscall 135 is ABI, its entry points are architecture specific
 * (__x64_sys_personality and __ia32_sys_personality on x86-64) and the syscall
 * table references them directly, so it is not part of the unit that the split
 * above replaces.
 */

#else /* !CONFIG_RUST */

static int execdomains_proc_show(struct seq_file *m, void *v)
{
	seq_puts(m, "0-0\tLinux           \t[kernel]\n");
	return 0;
}

static int __init proc_execdomains_init(void)
{
	proc_create_single("execdomains", 0, NULL, execdomains_proc_show);
	return 0;
}
module_init(proc_execdomains_init);

#endif /* CONFIG_RUST */
#endif /* CONFIG_PROC_FS */

SYSCALL_DEFINE1(personality, unsigned int, personality)
{
	unsigned int old = current->personality;

	if (personality != 0xffffffff)
		set_personality(personality);

	return old;
}
