/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between amiga_rust_shim.c and the Rust Amiga parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see amiga_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_AMIGA_RUST_H
#define _BLOCK_PARTITIONS_AMIGA_RUST_H

#include <linux/types.h>

/* Mirrors struct Entry in amiga_rust.rs; keep the field order identical. */
struct amiga_rust_part {
	int number;
	u64 from;
	u64 size;
	u8 dostype[4];
	int res;
	int spb;
};

/* Mirrors struct Msg in amiga_rust.rs; keep the field order identical. */
struct amiga_rust_msg {
	u32 kind;
	u32 p;
	u64 a;
	u64 b;
};

/* Diagnostic kinds, matching the MSG_* constants in amiga_rust.rs. */
#define AMIGA_MSG_RDB_READ_FAIL		1
#define AMIGA_MSG_TRASHED		2
#define AMIGA_MSG_BAD_CSUM		3
#define AMIGA_MSG_OVF_PART_BLOCK	4
#define AMIGA_MSG_PART_READ_FAIL	5
#define AMIGA_MSG_HS_OV			6
#define AMIGA_MSG_CYL_WARN		7
#define AMIGA_MSG_BPC_OV		8
#define AMIGA_MSG_NEED_64		9
#define AMIGA_MSG_NEED_LBD		10

/*
 * amiga.c can emit at most 16 scan diagnostics plus 16 chains of three
 * messages, so 128 slots can never be exhausted (see amiga_rust.rs).
 */
#define AMIGA_RUST_MSG_CAP		128

int rust_amiga_parse(void *ctx, bool (*read)(void *, u64, u8 *),
		     struct amiga_rust_part *out, int cap,
		     struct amiga_rust_msg *msgs, int msg_cap,
		     size_t *out_len, size_t *msg_len,
		     bool *rdb_found, u32 *blksize_out);

#endif /* _BLOCK_PARTITIONS_AMIGA_RUST_H */
