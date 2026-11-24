/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between ldm_rust_shim.c and the Rust LDM dynamic disk parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see ldm_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_LDM_RUST_H
#define _BLOCK_PARTITIONS_LDM_RUST_H

#include <linux/stddef.h>
#include <linux/types.h>

/* Mirrors struct Entry in ldm_rust.rs; keep the field order identical. */
struct ldm_rust_part {
	u64 from;
	u64 size;
};

_Static_assert(sizeof(struct ldm_rust_part) == 16,
	       "ldm_rust_part layout must match Entry in ldm_rust.rs");
_Static_assert(offsetof(struct ldm_rust_part, from) == 0,
	       "ldm_rust_part from offset must match Entry in ldm_rust.rs");
_Static_assert(offsetof(struct ldm_rust_part, size) == 8,
	       "ldm_rust_part size offset must match Entry in ldm_rust.rs");

/* Log levels, mirrors the LogLevel discriminants in ldm_rust.rs; keep the
 * numbers identical.
 */
#define LDM_RUST_CRIT	0
#define LDM_RUST_ERR	1
#define LDM_RUST_INFO	2
#define LDM_RUST_DEBUG	3

/*
 * The parser only reads whole 512-byte sectors through the callback and
 * emits one entry per data partition.  ldm_validate_partition_table() reads
 * sector 0 for the MS-DOS label, so read must serve sector 0 as well.
 */
int rust_ldm_parse(void *ctx, bool (*read)(void *, u64, u8 *),
		   void (*log)(void *, int, const char *, const char *),
		   u64 capacity, bool debug,
		   struct ldm_rust_part *out, int cap, size_t *out_len);

#endif /* _BLOCK_PARTITIONS_LDM_RUST_H */
