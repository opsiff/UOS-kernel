/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between sgi_rust_shim.c and the Rust SGI disk label parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see sgi_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_SGI_RUST_H
#define _BLOCK_PARTITIONS_SGI_RUST_H

#include <linux/types.h>

/* Mirrors struct Entry in sgi_rust.rs; keep the field order identical. */
struct sgi_rust_part {
	int number;
	u64 from;
	u64 size;
	int flags;
};

int rust_sgi_parse(void *ctx, bool (*read)(void *, u64, u8 *), int limit,
		   struct sgi_rust_part *out, int cap, size_t *out_len);

#endif /* _BLOCK_PARTITIONS_SGI_RUST_H */
