/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Model of linux/ctype.h for the differential harness. mac.c includes it for
 * historical reasons and never calls a ctype function on x86 (the powermac
 * block, the only user of the string helpers, is compiled out), so the stub
 * is intentionally empty.
 */
