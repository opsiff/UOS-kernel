/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_CRC_T10DIF_H
#define _LINUX_CRC_T10DIF_H

#include <linux/types.h>

u16 crc_t10dif_update(u16 crc, const u8 *p, size_t len);

static inline u16 crc_t10dif(const u8 *p, size_t len)
{
	return crc_t10dif_update(0, p, len);
}

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/crc/crc_t10dif.rs and lib/crc/crc-t10dif-main.c forwards
 * through this symbol. Remove together with the forwarder.
 */
#ifdef CONFIG_RUST
u16 crc_t10dif_update_rs(u16 crc, const u8 *p, size_t len);
#endif /* CONFIG_RUST */

#endif
