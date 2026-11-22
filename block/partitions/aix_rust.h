/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between aix_rust_shim.c and the Rust AIX parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see aix_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_AIX_RUST_H
#define _BLOCK_PARTITIONS_AIX_RUST_H

#include <linux/stddef.h>
#include <linux/types.h>

/* Mirrors struct LvInfo in aix_rust.rs; keep the layout identical. */
struct aix_lv_info {
	unsigned short pps_per_lv;
	unsigned short pps_found;
	unsigned char lv_is_contiguous;
};

_Static_assert(sizeof(struct aix_lv_info) == 6,
	       "aix_lv_info layout must match LvInfo in aix_rust.rs");

/* LVM_MAXLVS * sizeof(struct lvname) from aix.c. */
#define AIX_LVNAME_BYTES 16384

/* sizeof(struct pvd) from aix.c (32-byte header + 1016 ppe entries). */
#define AIX_PVD_SIZE 32544

/*
 * Event kinds, mirrors the kind constants in aix_rust.rs; keep the numbers
 * identical.
 */
#define AIX_KIND_PART		0
#define AIX_KIND_WARN		1
#define AIX_KIND_HDR_VERSION	2
#define AIX_KIND_HDR_UNSUPPORTED 3

/* Mirrors struct Entry in aix_rust.rs; keep the field order identical. */
struct aix_rust_part {
	int number;
	u64 from;
	u64 size;
	u8 kind;
	char name[65];
	u16 pps_found;
};

_Static_assert(sizeof(struct aix_rust_part) == 96,
	       "aix_rust_part layout must match Entry in aix_rust.rs");
_Static_assert(offsetof(struct aix_rust_part, from) == 8,
	       "aix_rust_part from offset must match Entry in aix_rust.rs");
_Static_assert(offsetof(struct aix_rust_part, size) == 16,
	       "aix_rust_part size offset must match Entry in aix_rust.rs");
_Static_assert(offsetof(struct aix_rust_part, kind) == 24,
	       "aix_rust_part kind offset must match Entry in aix_rust.rs");
_Static_assert(offsetof(struct aix_rust_part, name) == 25,
	       "aix_rust_part name offset must match Entry in aix_rust.rs");
_Static_assert(offsetof(struct aix_rust_part, pps_found) == 90,
	       "aix_rust_part pps_found offset must match Entry in aix_rust.rs");

/* One header event plus at most 1016 ppe entries plus at most limit warn
 * events fit in limit + AIX_EVENT_SLACK slots (see the bound in aix_rust.rs).
 */
#define AIX_EVENT_SLACK 1024

int rust_aix_parse(void *ctx, bool (*read)(void *, u64, u8 *), u64 capacity,
		   int limit, struct aix_lv_info *lvip, u8 *lvn, u8 *pvd,
		   struct aix_rust_part *out, int cap, size_t *out_len);

#endif /* _BLOCK_PARTITIONS_AIX_RUST_H */
