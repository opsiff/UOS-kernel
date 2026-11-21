// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust Atari parser.
//
// The parser itself lives in atari_rust.rs; this file only adapts the
// kernel's sector cache and parsed_partitions state to the parser's callback
// interface and replays the event stream (partitions, pp_buf markers and the
// diagnostic messages) in the exact order atari.c produces it. It is
// transitional scaffolding: once the parser owns the state type, this file
// and atari.c both go away.
#include <linux/kconfig.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "check.h"
#include "atari_rust.h"

/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead of
 * handing out a pointer that could outlive the sector.
 */
static bool atari_rust_read(void *ctx, u64 sector, u8 *out)
{
	struct parsed_partitions *state = ctx;
	Sector sect;
	unsigned char *data;

	data = read_part_sector(state, sector, &sect);
	if (!data)
		return false;
	memcpy(out, data, 512);
	put_dev_sector(sect);
	return true;
}

int atari_partition_rust(struct parsed_partitions *state)
{
	struct atari_rust_part *parts;
	size_t n = 0, i;
	int ret;

	/*
	 * ATARI partition scheme supports 512 lba only; bail early exactly
	 * like atari.c, before any sector is read.
	 */
	if (queue_logical_block_size(state->disk->queue) != 512)
		return 0;

	/* limit + ATARI_EVENT_SLACK: markers and diagnostics add at most 16
	 * events beyond the slot-bounded partition entries (atari_rust.rs).
	 */
	parts = kcalloc(state->limit + ATARI_EVENT_SLACK, sizeof(*parts),
			GFP_KERNEL);
	if (!parts)
		return -1;

	ret = rust_atari_parse(state, atari_rust_read,
			       get_capacity(state->disk), state->limit,
			       parts, state->limit + ATARI_EVENT_SLACK, &n);
	if (ret != 1 && ret != -1) {
		kfree(parts);
		return ret;
	}

	/*
	 * Replay the event stream in order. put_partition() reproduces the
	 * " nameN" text and the marker strings reproduce the seq_buf_puts()
	 * calls of atari.c, so pp_buf ends byte for byte identical; the
	 * diagnostic messages keep the exact printk() strings of atari.c.
	 * On the mid-walk read failure (-1) atari.c has already written its
	 * markers and entries into pp_buf and prints nothing further, so the
	 * events replayed so far match, and no trailing newline is added.
	 */
	for (i = 0; i < n; i++) {
		struct atari_rust_part *p = &parts[i];

		switch (p->kind) {
		case ATARI_KIND_PART:
			put_partition(state, p->number, p->from, p->size);
			break;
		case ATARI_KIND_MARK_AHDI:
			seq_buf_puts(&state->pp_buf, " AHDI");
			break;
		case ATARI_KIND_MARK_XGM_OPEN:
			seq_buf_puts(&state->pp_buf, " XGM<");
			break;
		case ATARI_KIND_MARK_CLOSE:
			seq_buf_puts(&state->pp_buf, " >");
			break;
		case ATARI_KIND_MARK_ICD_OPEN:
			seq_buf_puts(&state->pp_buf, " ICD<");
			break;
		case ATARI_KIND_MARK_NEWLINE:
			seq_buf_puts(&state->pp_buf, "\n");
			break;
		case ATARI_KIND_LOG_READ_FAIL:
			printk(" block %ld read failed\n",
			       (unsigned long)p->from);
			break;
		case ATARI_KIND_LOG_BAD_FIRST:
			printk("\nFirst sub-partition in extended partition is not valid!\n");
			break;
		case ATARI_KIND_LOG_BAD_ID:
			printk("\nID of extended partition is not XGM!\n");
			break;
		case ATARI_KIND_LOG_MAX:
			printk("\nMaximum number of partitions reached!\n");
			break;
		}
	}
	kfree(parts);
	return ret;
}
