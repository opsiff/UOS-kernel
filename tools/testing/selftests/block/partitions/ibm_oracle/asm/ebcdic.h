/* SPDX-License-Identifier: GPL-2.0 */
/*
 * EBCASC()/ASCEBC() of arch/s390/include/asm/ebcdic.h, reimplemented as a
 * plain table walk. The tables are script-extracted from
 * arch/s390/kernel/ebcdic.c (see extract-ebcdic.py).
 */
#ifndef _EBCDIC_H
#define _EBCDIC_H

#include "ebcdic_tables.h"

static inline void ebcdic_convert(const unsigned char *tbl,
				  volatile char *addr, unsigned long nr)
{
	unsigned long i;

	for (i = 0; i < nr; i++)
		addr[i] = tbl[(unsigned char)addr[i]];
}

#define EBCASC(addr, nr) ebcdic_convert(_ebcasc, addr, nr)
#define ASCEBC(addr, nr) ebcdic_convert(_ascebc, addr, nr)

#endif
