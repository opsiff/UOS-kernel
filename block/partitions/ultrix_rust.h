/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between ultrix_rust_shim.c and the Rust Ultrix parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see ultrix_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_ULTRIX_RUST_H
#define _BLOCK_PARTITIONS_ULTRIX_RUST_H

#include <linux/types.h>

/* Mirrors struct Entry in ultrix_rust.rs; keep the field order identical. */
struct rust_part {
	int number;
	u64 from;
	u64 size;
};

int rust_ultrix_parse(void *ctx, bool (*read)(void *, u64, u8 *),
		      struct rust_part *out, int cap, size_t *out_len);

#endif /* _BLOCK_PARTITIONS_ULTRIX_RUST_H */
