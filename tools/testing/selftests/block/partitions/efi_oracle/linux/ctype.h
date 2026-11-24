/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Model of isprint(): the kernel ctype table marks 0x20..0x7e printable
 * and nothing above 0x7f; efi.c only ever passes a value masked to 7 bits.
 * The glibc macro and function of the same name are shadowed so efi.c's
 * calls reach this model.
 */
#ifndef _MODEL_LINUX_CTYPE_H
#define _MODEL_LINUX_CTYPE_H

static inline int model_isprint(int c)
{
	return c >= 0x20 && c <= 0x7e;
}

#ifdef isprint
#undef isprint
#endif
#define isprint(c) model_isprint(c)

#endif
