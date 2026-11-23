/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Minimal model of crc32() as efi.c calls it: the little-endian Ethernet
 * polynomial, seeded with the caller's value, no pre or post inversion,
 * matching include/linux/crc32.h and lib/crc/crc32.c byte for byte.
 */
#ifndef _MODEL_LINUX_CRC32_H
#define _MODEL_LINUX_CRC32_H

#include <stddef.h>
#include <stdint.h>

#define CRC32_POLY_LE 0xedb88320

static inline uint32_t crc32(uint32_t crc, const void *p, size_t len)
{
	const unsigned char *b = p;
	int i;

	while (len--) {
		crc ^= *b++;
		for (i = 0; i < 8; i++)
			crc = (crc >> 1) ^ ((crc & 1) ? CRC32_POLY_LE : 0);
	}
	return crc;
}

#endif
