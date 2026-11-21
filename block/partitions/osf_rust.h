/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between osf_rust_shim.c and the Rust OSF/1 parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see osf_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_OSF_RUST_H
#define _BLOCK_PARTITIONS_OSF_RUST_H

#include <linux/types.h>

/* Mirrors struct Entry in osf_rust.rs; keep the field order identical. */
struct rust_osf_part {
	int number;
	u64 from;
	u64 size;
};

int rust_osf_parse(void *ctx, bool (*read)(void *, u64, u8 *), int limit,
		   struct rust_osf_part *out, int cap, size_t *out_len);

#endif /* _BLOCK_PARTITIONS_OSF_RUST_H */
