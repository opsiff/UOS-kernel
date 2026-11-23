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
 * The parser flushes full buffers through the replay callback, so this only
 * bounds how many events each callback invocation replays; 1024 events is a
 * 40 KiB GFP_KERNEL allocation, far below the order-7 block the worst-case
 * single buffer would need.
 */
#define ACORN_BUF_EVENTS 1024

/* Replay callback: state is the parsed_partitions of the calling shim. */
typedef void (*acorn_rust_flush_fn)(void *ctx,
				    const struct acorn_rust_event *events,
				    size_t n);

int rust_adfspart_check_ICS(void *ctx, bool (*read)(void *, u64, u8 *),
			    acorn_rust_flush_fn flush, int limit,
			    struct acorn_rust_event *out, int cap,
			    size_t *out_len);
int rust_adfspart_check_POWERTEC(void *ctx, bool (*read)(void *, u64, u8 *),
				 acorn_rust_flush_fn flush,
				 struct acorn_rust_event *out, int cap,
				 size_t *out_len);
int rust_adfspart_check_EESOX(void *ctx, bool (*read)(void *, u64, u8 *),
			      acorn_rust_flush_fn flush, u64 capacity,
			      struct acorn_rust_event *out, int cap,
			      size_t *out_len);
int rust_adfspart_check_CUMANA(void *ctx, bool (*read)(void *, u64, u8 *),
			       acorn_rust_flush_fn flush, int limit,
			       struct acorn_rust_event *out, int cap,
			       size_t *out_len);
int rust_adfspart_check_ADFS(void *ctx, bool (*read)(void *, u64, u8 *),
			     acorn_rust_flush_fn flush, u64 capacity, int limit,
			     struct acorn_rust_event *out, int cap,
			     size_t *out_len);

#endif /* _BLOCK_PARTITIONS_ACORN_RUST_H */
