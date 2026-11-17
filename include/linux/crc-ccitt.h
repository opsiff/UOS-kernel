/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_CRC_CCITT_H
#define _LINUX_CRC_CCITT_H

#include <linux/types.h>

extern u16 const crc_ccitt_table[256];

extern u16 crc_ccitt(u16 crc, const u8 *buffer, size_t len);

static inline u16 crc_ccitt_byte(u16 crc, const u8 c)
{
	return (crc >> 8) ^ crc_ccitt_table[(crc ^ c) & 0xff];
}

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/crc/crc_ccitt.rs and lib/crc/crc-ccitt.c forwards through this
 * symbol. Remove together with the forwarder.
 */
#ifdef CONFIG_RUST
u16 crc_ccitt_rs(u16 crc, const u8 *buffer, size_t len);
#endif /* CONFIG_RUST */

#endif /* _LINUX_CRC_CCITT_H */
