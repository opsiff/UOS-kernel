/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2016 Thomas Gleixner.
 * Copyright (C) 2016-2017 Christoph Hellwig.
 */

#ifndef __LINUX_GROUP_CPUS_H
#define __LINUX_GROUP_CPUS_H
#include <linux/kernel.h>
#include <linux/cpu.h>

struct cpumask *group_cpus_evenly(unsigned int numgrps, unsigned int *nummasks);

#ifdef CONFIG_RUST
/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/group_cpus.rs; lib/group_cpus.c keeps the C ABI and the
 * EXPORT_SYMBOL_GPL() by forwarding through this symbol.  With
 * CONFIG_RUST=n the original C implementation in lib/group_cpus.c is
 * used instead, so a kernel without Rust support still links.
 */
struct cpumask *group_cpus_evenly_rs(unsigned int numgrps, unsigned int *nummasks);
#endif

#endif
