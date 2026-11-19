// SPDX-License-Identifier: GPL-2.0

#include <linux/printk.h>

__rust_helper void rust_helper_pr_info_str(const char *msg)
{
	pr_info("%s", msg);
}

__rust_helper void rust_helper_printk_cpu_sync_get_irqsave(unsigned long *flags)
{
	printk_cpu_sync_get_irqsave(*flags);
}

__rust_helper void rust_helper_printk_cpu_sync_put_irqrestore(unsigned long flags)
{
	printk_cpu_sync_put_irqrestore(flags);
}
