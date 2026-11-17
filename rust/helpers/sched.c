// SPDX-License-Identifier: GPL-2.0

#include <linux/sched.h>

__rust_helper int rust_helper_cond_resched(void)
{
	return cond_resched();
}

__rust_helper bool rust_helper_need_resched(void)
{
	return need_resched();
}

__rust_helper pid_t rust_helper_task_pid_nr(struct task_struct *tsk)
{
	return task_pid_nr(tsk);
}

__rust_helper const char *rust_helper_task_comm(struct task_struct *tsk)
{
	return tsk->comm;
}
