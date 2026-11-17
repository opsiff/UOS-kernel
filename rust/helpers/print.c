// SPDX-License-Identifier: GPL-2.0

#include <linux/printk.h>

__rust_helper void rust_helper_pr_info_str(const char *msg)
{
	pr_info("%s", msg);
}
