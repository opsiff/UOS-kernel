/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_CRC4_H
#define _LINUX_CRC4_H

#include <linux/types.h>

extern uint8_t crc4(uint8_t c, uint64_t x, int bits);

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/crc/crc4.rs and lib/crc/crc4.c forwards through this symbol.
 * Remove together with the forwarder.
 */
#ifdef CONFIG_RUST
uint8_t crc4_rs(uint8_t c, uint64_t x, int bits);
#endif /* CONFIG_RUST */

#endif /* _LINUX_CRC4_H */
