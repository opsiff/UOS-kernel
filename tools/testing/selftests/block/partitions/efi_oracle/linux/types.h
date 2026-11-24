/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Minimal model of include/linux/types.h for the layout probe, matching
 * the width efi_rust.h relies on.
 */
#ifndef _MODEL_LINUX_TYPES_H
#define _MODEL_LINUX_TYPES_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#endif
