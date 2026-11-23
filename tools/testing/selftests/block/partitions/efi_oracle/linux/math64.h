/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Model of div_u64() on 64-bit targets: a plain unsigned divide.
 */
#ifndef _MODEL_LINUX_MATH64_H
#define _MODEL_LINUX_MATH64_H

#include <stdint.h>

static inline uint64_t div_u64(uint64_t dividend, uint64_t divisor)
{
	return dividend / divisor;
}

#endif
