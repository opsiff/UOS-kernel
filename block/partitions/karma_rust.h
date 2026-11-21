/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between karma_rust_shim.c and the Rust Karma parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see karma_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_KARMA_RUST_H
#define _BLOCK_PARTITIONS_KARMA_RUST_H

#include <linux/types.h>

/* Mirrors struct Entry in karma_rust.rs; keep the field order identical. */
struct rust_karma_part {
	int number;
	u64 from;
	u64 size;
};

int rust_karma_parse(void *ctx, bool (*read)(void *, u64, u8 *), int limit,
		     struct rust_karma_part *out, int cap, size_t *out_len);

#endif /* _BLOCK_PARTITIONS_KARMA_RUST_H */
