// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust SYSV68 parser.
//
// The parser itself lives in sysv68_rust.rs; this file only adapts the kernel's
// sector cache and parsed_partitions state to the parser's callback interface.
// It is transitional scaffolding: once the parser owns the state type, this
// file and sysv68.c both go away.
#include <linux/kconfig.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "check.h"
#include "sysv68_rust.h"

/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead of
 * handing out a pointer that could outlive the sector.
 */
static bool sysv68_rust_read(void *ctx, u64 sector, u8 *out)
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

int sysv68_partition_rust(struct parsed_partitions *state)
{
	struct sysv68_rust_part *parts;
	size_t n = 0, i;
	int slices = 0;
	int ret;

	parts = kcalloc(state->limit, sizeof(*parts), GFP_KERNEL);
	if (!parts)
		return -1;

	ret = rust_sysv68_parse(state, sysv68_rust_read, state->limit, parts,
				state->limit, &slices, &n);
	if (ret != 1) {
		kfree(parts);
		/*
		 * -3: entry buffer exhausted. DISK_MAX_PARTS cannot be reached
		 * because one slice-table sector holds at most 64 entries, but a
		 * truncated table must never be claimed as recognised.
		 */
		if (ret == -3)
			return 0;
		return ret;
	}

	/*
	 * Reproduce the pp_buf text of sysv68_partition() exactly: the header
	 * carries the slice count after the whole-disk entry was subtracted,
	 * and every slice appends its index in "(s%u)". Getting this wrong
	 * glues the next printk onto the partition list.
	 */
	seq_buf_printf(&state->pp_buf, "sysV68: %s(s%u)", state->name, slices);
	for (i = 0; i < n; i++) {
		struct sysv68_rust_part *p = &parts[i];

		put_partition(state, p->number, p->from, p->size);
		seq_buf_printf(&state->pp_buf, "(s%u)", p->number - 1);
	}
	seq_buf_puts(&state->pp_buf, "\n");
	kfree(parts);
	return 1;
}
