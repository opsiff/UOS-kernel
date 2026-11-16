/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_CRC7_H
#define _LINUX_CRC7_H
#include <linux/types.h>

extern u8 crc7_be(u8 crc, const u8 *buffer, size_t len);

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/crc/crc7.rs and lib/crc/crc7.c forwards through this symbol.
 * Remove together with the forwarder.
 */
#ifdef CONFIG_RUST
u8 crc7_be_rs(u8 crc, const u8 *buffer, size_t len);
#endif /* CONFIG_RUST */

#endif
