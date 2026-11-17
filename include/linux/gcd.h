/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _GCD_H
#define _GCD_H

#include <linux/compiler.h>
#include <linux/jump_label.h>

DECLARE_STATIC_KEY_TRUE(efficient_ffs_key);

unsigned long gcd(unsigned long a, unsigned long b) __attribute_const__;

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/algo/gcd.rs and lib/math/gcd.c forwards through this symbol.
 * Remove together with the forwarder.
 */
#ifdef CONFIG_RUST
unsigned long gcd_rs(unsigned long a, unsigned long b);
#endif /* CONFIG_RUST */

#endif /* _GCD_H */
