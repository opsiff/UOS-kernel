// SPDX-License-Identifier: GPL-2.0

#include <linux/idr.h>
#include <linux/pid_namespace.h>
#include <linux/sched.h>

/*
 * The cursor of the current task's pid-namespace idr allocator: the same
 * expression fs/proc/loadavg.c prints as the last field.
 */
__rust_helper unsigned int rust_helper_loadavg_idr_cursor(void)
{
	return idr_get_cursor(&task_active_pid_ns(current)->idr);
}
