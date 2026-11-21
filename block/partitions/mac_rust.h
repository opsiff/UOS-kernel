/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between mac_rust_shim.c and the Rust Mac partition parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see mac_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_MAC_RUST_H
#define _BLOCK_PARTITIONS_MAC_RUST_H

#include <linux/types.h>

/* Mirrors struct Entry in mac_rust.rs; keep the field order identical. */
struct rust_mac_part {
	int number;
	u64 from;
	u64 size;
	int flags;
};

int rust_mac_parse(void *ctx, bool (*read)(void *, u64, u8 *), int limit,
		   u32 dev, struct rust_mac_part *out, int cap, size_t *out_len);

#endif /* _BLOCK_PARTITIONS_MAC_RUST_H */
