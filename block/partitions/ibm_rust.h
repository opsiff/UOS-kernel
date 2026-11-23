/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between ibm_rust_shim.c and the Rust IBM DASD label parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see ibm_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_IBM_RUST_H
#define _BLOCK_PARTITIONS_IBM_RUST_H

#include <linux/stddef.h>
#include <linux/types.h>

/* Mirrors struct DasdInfo in ibm_rust.rs; keep the layout identical. */
struct ibm_rust_dasd_info {
	u32 cu_type;
	u32 dev_type;
	u32 label_block;
	u32 format;
	u8 kind[5];
};

_Static_assert(sizeof(struct ibm_rust_dasd_info) == 24,
	       "ibm_rust_dasd_info layout must match DasdInfo in ibm_rust.rs");
_Static_assert(offsetof(struct ibm_rust_dasd_info, kind) == 16,
	       "ibm_rust_dasd_info kind offset must match DasdInfo in ibm_rust.rs");

/*
 * sizeof(union label_t) from ibm.c (vtoc_volume_label_cdl 84 /
 * vtoc_volume_label_ldl 88 / vtoc_cms_label 80).
 */
#define IBM_LABEL_UNION_SIZE 88

/* DASD_VOL_ID_LEN from ibm.c. */
#define IBM_DASD_VOL_ID_LEN 6

/*
 * Event kinds, mirrors the kind constants in ibm_rust.rs; keep the numbers
 * identical.
 */
#define IBM_EVT_HEADER_VOL1		0
#define IBM_EVT_HEADER_LNX1		1
#define IBM_EVT_HEADER_CMS1		2
#define IBM_EVT_HEADER_CMS1_MDSK	3
#define IBM_EVT_NONL			4
#define IBM_EVT_PART			5
#define IBM_EVT_NL			6

/* Mirrors struct Entry in ibm_rust.rs; keep the field order identical. */
struct ibm_rust_part {
	int number;
	u64 from;
	u64 size;
	u8 kind;
	char name[IBM_DASD_VOL_ID_LEN + 1];
};

_Static_assert(sizeof(struct ibm_rust_part) == 32,
	       "ibm_rust_part layout must match Entry in ibm_rust.rs");
_Static_assert(offsetof(struct ibm_rust_part, from) == 8,
	       "ibm_rust_part from offset must match Entry in ibm_rust.rs");
_Static_assert(offsetof(struct ibm_rust_part, size) == 16,
	       "ibm_rust_part size offset must match Entry in ibm_rust.rs");
_Static_assert(offsetof(struct ibm_rust_part, kind) == 24,
	       "ibm_rust_part kind offset must match Entry in ibm_rust.rs");
_Static_assert(offsetof(struct ibm_rust_part, name) == 25,
	       "ibm_rust_part name offset must match Entry in ibm_rust.rs");

/*
 * One header event plus at most limit part events plus one newline fit in
 * limit + IBM_EVENT_SLACK slots (see the bound in ibm_rust.rs).
 */
#define IBM_EVENT_SLACK 4

int rust_ibm_parse(void *ctx, bool (*read)(void *, u64, u8 *), u8 heads,
		   u8 sectors, u16 cylinders, int blocksize, u64 nr_sectors,
		   int limit, const struct ibm_rust_dasd_info *info, u8 *label,
		   struct ibm_rust_part *out, int cap, size_t *out_len);

#endif /* _BLOCK_PARTITIONS_IBM_RUST_H */
