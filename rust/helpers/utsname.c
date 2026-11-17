// SPDX-License-Identifier: GPL-2.0

#include <linux/atomic.h>
#include <linux/nsproxy.h>
#include <linux/sched.h>
#include <linux/sysctl.h>
#include <linux/utsname.h>
#include <linux/wait.h>

__rust_helper struct uts_namespace *rust_helper_uts_ns_of_current(void)
{
	return current->nsproxy->uts_ns;
}

__rust_helper void rust_helper_uts_sem_down_read(void)
{
	down_read(&uts_sem);
}

__rust_helper void rust_helper_uts_sem_up_read(void)
{
	up_read(&uts_sem);
}

__rust_helper void rust_helper_uts_sem_down_write(void)
{
	down_write(&uts_sem);
}

__rust_helper void rust_helper_uts_sem_up_write(void)
{
	up_write(&uts_sem);
}

__rust_helper void rust_helper_ctl_table_poll_init(struct ctl_table_poll *poll)
{
	atomic_set(&poll->event, 0);
	init_waitqueue_head(&poll->wait);
}
