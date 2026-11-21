// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust Karma parser.
//
// The parser itself lives in karma_rust.rs; this file only adapts the kernel's
// sector cache and parsed_partitions state to the parser's callback interface.
// It is transitional scaffolding: once the parser owns the state type, this
// file and karma.c both go away.
#include <linux/kconfig.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "check.h"
#include "karma_rust.h"

/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead of
 * handing out a pointer that could outlive the sector.
 */
static bool karma_rust_read(void *ctx, u64 sector, u8 *out)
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

int karma_partition_rust(struct parsed_partitions *state)
{
	struct rust_karma_part *parts;
	size_t n = 0, i;
	int ret;

	parts = kcalloc(state->limit, sizeof(*parts), GFP_KERNEL);
	if (!parts)
		return -1;

	ret = rust_karma_parse(state, karma_rust_read, state->limit, parts,
			       state->limit, &n);
	if (ret != 1) {
		kfree(parts);
		return ret;
	}

	for (i = 0; i < n; i++) {
		struct rust_karma_part *p = &parts[i];
		/*
		 * parts[] is sized by limit and the parser already stops at
		 * limit, so this guard is defensive rather than a behaviour
		 * change, mirroring the put_partition() guard in check.h.
		 */
		if (p->number < state->limit)
			put_partition(state, p->number, p->from, p->size);
	}
	kfree(parts);
	seq_buf_puts(&state->pp_buf, "\n");
	return 1;
}
