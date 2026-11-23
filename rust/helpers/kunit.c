// SPDX-License-Identifier: GPL-2.0

#include <kunit/test-bug.h>
#include <linux/mm.h>

__rust_helper struct kunit *rust_helper_kunit_get_current_test(void)
{
	return kunit_get_current_test();
}

__rust_helper void rust_helper_kunit_set_task_size(struct mm_struct *mm)
{
	mm->task_size = TASK_SIZE;
}
