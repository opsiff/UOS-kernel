/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Minimal model of the pieces of include/linux/kernel.h that efi.c uses.
 * pr_warn prints to stdout so the warning stream is compared in program
 * order against the Rust harness; pr_debug is dropped exactly like a
 * non-DYNAMIC_DEBUG kernel build drops it (arguments not evaluated).
 */
#ifndef _MODEL_LINUX_KERNEL_H
#define _MODEL_LINUX_KERNEL_H

#include <stdio.h>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

#define min(x, y) ((x) < (y) ? (x) : (y))
#define max(x, y) ((x) > (y) ? (x) : (y))

#define pr_fmt(fmt) fmt
#define pr_warn(fmt, ...) printf(fmt, ##__VA_ARGS__)
#define pr_debug(fmt, ...) ((void)0)

#define __init
#define __maybe_unused __attribute__((__unused__))

/* The __setup entry of efi.c is registered nowhere in the model; the
 * oracle driver calls force_gpt_fn() directly.
 */
#define __setup(str, fn)

#endif
