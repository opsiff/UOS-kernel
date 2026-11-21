/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between sun_rust_shim.c and the Rust Sun parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see sun_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_SUN_RUST_H
#define _BLOCK_PARTITIONS_SUN_RUST_H

#include <linux/types.h>

/* Mirrors struct Entry in sun_rust.rs; keep the field order identical. */
struct rust_sun_part {
	int number;
	u64 from;
	u64 size;
	int flags;
};

int rust_sun_parse(void *ctx, bool (*read)(void *, u64, u8 *),
		   struct rust_sun_part *out, int cap, size_t *out_len);

#endif /* _BLOCK_PARTITIONS_SUN_RUST_H */
