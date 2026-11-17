/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LCM_H
#define _LCM_H

#include <linux/compiler.h>

unsigned long lcm(unsigned long a, unsigned long b) __attribute_const__;
unsigned long lcm_not_zero(unsigned long a, unsigned long b) __attribute_const__;

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/algo/lcm.rs and lib/math/lcm.c forwards through these symbols.
 * Remove together with the forwarders.
 */
#ifdef CONFIG_RUST
unsigned long lcm_rs(unsigned long a, unsigned long b);
unsigned long lcm_not_zero_rs(unsigned long a, unsigned long b);
#endif

#endif /* _LCM_H */
