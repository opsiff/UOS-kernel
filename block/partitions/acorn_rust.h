/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between acorn_rust_shim.c and the Rust Acorn parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see acorn_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_ACORN_RUST_H
#define _BLOCK_PARTITIONS_ACORN_RUST_H

#include <linux/stddef.h>
#include <linux/types.h>

/*
 * Event kinds, mirrors the kind constants in acorn_rust.rs; keep the numbers
 * identical.
 */
#define ACORN_EV_PART	1
#define ACORN_EV_TEXT	2
#define ACORN_EV_NAME	3

/* Mirrors struct Ev in acorn_rust.rs; keep the layout identical. */
struct acorn_rust_event {
	u8 kind;
	u8 tlen;
	u16 rsvd;
	int number;
	u64 from;
	u64 size;
	u8 text[16];
};

_Static_assert(sizeof(struct acorn_rust_event) == 40,
	       "acorn_rust_event layout must match Ev in acorn_rust.rs");
_Static_assert(offsetof(struct acorn_rust_event, number) == 4,
	       "acorn_rust_event number offset must match Ev in acorn_rust.rs");
_Static_assert(offsetof(struct acorn_rust_event, from) == 8,
	       "acorn_rust_event from offset must match Ev in acorn_rust.rs");
_Static_assert(offsetof(struct acorn_rust_event, size) == 16,
	       "acorn_rust_event size offset must match Ev in acorn_rust.rs");
_Static_assert(offsetof(struct acorn_rust_event, text) == 24,
	       "acorn_rust_event text offset must match Ev in acorn_rust.rs");

/*
 * One CUMANA loop iteration emits at most 49 events (marker, partition, one
 * linux sub-table of 3 texts and 44 partitions), and the loop runs at most
 * limit times, so limit * ACORN_EVENT_SLACK slots always suffice (see the
 * bound in acorn_rust.rs).
 */
#define ACORN_EVENT_SLACK 49

int rust_adfspart_check_ICS(void *ctx, bool (*read)(void *, u64, u8 *),
			    int limit, struct acorn_rust_event *out, int cap,
			    size_t *out_len);
int rust_adfspart_check_POWERTEC(void *ctx, bool (*read)(void *, u64, u8 *),
				 struct acorn_rust_event *out, int cap,
				 size_t *out_len);
int rust_adfspart_check_EESOX(void *ctx, bool (*read)(void *, u64, u8 *),
			      u64 capacity, struct acorn_rust_event *out,
			      int cap, size_t *out_len);
int rust_adfspart_check_CUMANA(void *ctx, bool (*read)(void *, u64, u8 *),
			       int limit, struct acorn_rust_event *out,
			       int cap, size_t *out_len);
int rust_adfspart_check_ADFS(void *ctx, bool (*read)(void *, u64, u8 *),
			     u64 capacity, int limit,
			     struct acorn_rust_event *out, int cap,
			     size_t *out_len);

#endif /* _BLOCK_PARTITIONS_ACORN_RUST_H */
