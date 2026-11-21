/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between atari_rust_shim.c and the Rust Atari parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see atari_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_ATARI_RUST_H
#define _BLOCK_PARTITIONS_ATARI_RUST_H

#include <linux/stddef.h>
#include <linux/types.h>

/* Event kinds, mirrors the kind constants in atari_rust.rs; keep the numbers
 * identical. */
#define ATARI_KIND_PART		0
#define ATARI_KIND_MARK_AHDI	1
#define ATARI_KIND_MARK_XGM_OPEN 2
#define ATARI_KIND_MARK_CLOSE	3
#define ATARI_KIND_MARK_ICD_OPEN 4
#define ATARI_KIND_MARK_NEWLINE 5
#define ATARI_KIND_LOG_READ_FAIL 6
#define ATARI_KIND_LOG_BAD_FIRST 7
#define ATARI_KIND_LOG_BAD_ID	8
#define ATARI_KIND_LOG_MAX	9

/* Mirrors struct Entry in atari_rust.rs; keep the field order identical. */
struct atari_rust_part {
	int number;
	u64 from;
	u64 size;
	u8 kind;
};

_Static_assert(sizeof(struct atari_rust_part) == 32,
	       "atari_rust_part layout must match Entry in atari_rust.rs");
_Static_assert(offsetof(struct atari_rust_part, from) == 8,
	       "atari_rust_part from offset must match Entry in atari_rust.rs");
_Static_assert(offsetof(struct atari_rust_part, size) == 16,
	       "atari_rust_part size offset must match Entry in atari_rust.rs");
_Static_assert(offsetof(struct atari_rust_part, kind) == 24,
	       "atari_rust_part kind offset must match Entry in atari_rust.rs");

/* Marker and diagnostic events can add at most this many entries beyond the
 * slot-bounded partition events; see EVENT_SLACK in atari_rust.rs. */
#define ATARI_EVENT_SLACK 16

int rust_atari_parse(void *ctx, bool (*read)(void *, u64, u8 *), u64 capacity,
		     int limit, struct atari_rust_part *out, int cap,
		     size_t *out_len);

#endif /* _BLOCK_PARTITIONS_ATARI_RUST_H */
