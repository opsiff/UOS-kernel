/* SPDX-License-Identifier: GPL-2.0-only */
/*
 *	crc16.h - CRC-16 routine
 *
 * Implements the standard CRC-16:
 *   Width 16
 *   Poly  0x8005 (x^16 + x^15 + x^2 + 1)
 *   Init  0
 *
 * Copyright (c) 2005 Ben Gardner <bgardner@wabtec.com>
 */

#ifndef __CRC16_H
#define __CRC16_H

#include <linux/types.h>

u16 crc16(u16 crc, const u8 *p, size_t len);

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/crc/crc16.rs and lib/crc/crc16.c forwards through this symbol.
 * Remove together with the forwarder.
 */
#ifdef CONFIG_RUST
u16 crc16_rs(u16 crc, const u8 *p, size_t len);
#endif /* CONFIG_RUST */

#endif /* __CRC16_H */

