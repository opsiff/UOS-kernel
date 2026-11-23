// SPDX-License-Identifier: GPL-2.0

#include <linux/kernel_stat.h>
#include <linux/time_namespace.h>
#include <linux/timekeeping.h>

/*
 * The three helpers below are used only by fs/proc/uptime.rs, so they carry
 * the uptime_ unit prefix (unified-naming convention). All three wrap
 * static inlines the Rust side cannot call directly; the definitions are
 * plain one-line forwarding, the same shape as the other helpers.
 */

__rust_helper u64 rust_helper_uptime_kcpustat_field_total(enum cpu_usage_stat usage,
							  const struct cpumask *cpus)
{
	return kcpustat_field_total(usage, cpus);
}

__rust_helper void rust_helper_uptime_timens_add_boottime(struct timespec64 *ts)
{
	timens_add_boottime(ts);
}

__rust_helper void rust_helper_uptime_ktime_get_boottime_ts64(struct timespec64 *ts)
{
	ktime_get_boottime_ts64(ts);
}
