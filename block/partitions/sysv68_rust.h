/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between sysv68_rust_shim.c and the Rust SYSV68 parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see sysv68_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_SYSV68_RUST_H
#define _BLOCK_PARTITIONS_SYSV68_RUST_H

#include <linux/types.h>

/* Mirrors struct Entry in sysv68_rust.rs; keep the field order identical. */
struct sysv68_rust_part {
	int number;
	u64 from;
	u64 size;
};

int rust_sysv68_parse(void *ctx, bool (*read)(void *, u64, u8 *), int limit,
		      struct sysv68_rust_part *out, int cap, int *slices,
		      size_t *out_len);

#endif /* _BLOCK_PARTITIONS_SYSV68_RUST_H */
