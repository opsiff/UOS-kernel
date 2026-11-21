// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust Ultrix parser.
//
// The parser itself lives in ultrix_rust.rs; this file only adapts the
// kernel's sector cache and parsed_partitions state to the parser's callback
// interface. It is transitional scaffolding: once the parser owns the state
// type, this file and ultrix.c both go away.
#include <linux/string.h>

#include "check.h"
#include "ultrix_rust.h"

/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead of
 * handing out a pointer that could outlive the sector.
 */
static bool ultrix_rust_read(void *ctx, u64 sector, u8 *out)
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

int ultrix_partition_rust(struct parsed_partitions *state)
{
	struct rust_part parts[8];
	size_t n = 0, i;
	int ret;

	ret = rust_ultrix_parse(state, ultrix_rust_read, parts, 8, &n);
	if (ret != 1)
		return ret;

	/*
	 * Reproduce the pp_buf text of ultrix_partition() exactly: one
	 * put_partition() call per entry, then the trailing newline. Getting
	 * this wrong glues the next printk onto the partition list.
	 */
	for (i = 0; i < n; i++) {
		struct rust_part *p = &parts[i];

		/* put_partition() guards n < limit itself, as in ultrix.c. */
		put_partition(state, p->number, p->from, p->size);
	}
	seq_buf_puts(&state->pp_buf, "\n");
	return 1;
}
