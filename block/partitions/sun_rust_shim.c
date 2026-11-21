// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust Sun parser.
//
// The parser itself lives in sun_rust.rs; this file only adapts the kernel's
// sector cache and parsed_partitions state to the parser's callback interface.
// It is transitional scaffolding: once the parser owns the state type, this
// file and sun.c both go away.
#include <linux/kconfig.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/printk.h>

#include "check.h"
#include "sun_rust.h"

/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead of
 * handing out a pointer that could outlive the sector.
 */
static bool sun_rust_read(void *ctx, u64 sector, u8 *out)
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

int sun_partition_rust(struct parsed_partitions *state)
{
	struct rust_sun_part parts[8];
	size_t n = 0, i;
	int ret;

	ret = rust_sun_parse(state, sun_rust_read, parts, 8, &n);
	if (ret != 1) {
		/*
		 * 2: the label magic matched but the checksum is bad. sun.c
		 * prints the warning here and reports "not ours"; reproduce the
		 * exact message and the 0 so dmesg stays identical.
		 */
		if (ret == 2) {
			printk("Dev %s Sun disklabel: Csum bad, label corrupted\n",
			       state->disk->disk_name);
			return 0;
		}
		return ret;
	}

	/*
	 * Reproduce the pp_buf text of sun_partition() exactly: one
	 * put_partition() call per entry, then the trailing newline. Getting
	 * this wrong glues the next printk onto the partition list.
	 */
	for (i = 0; i < n; i++) {
		struct rust_sun_part *p = &parts[i];

		/*
		 * sun.c writes flags right after put_partition() and does not
		 * guard it; slot <= 8 and state->limit is DISK_MAX_PARTS, so
		 * the write is always in range. put_partition() guards
		 * n < limit itself, as in sun.c.
		 */
		put_partition(state, p->number, p->from, p->size);
		state->parts[p->number].flags = p->flags;
	}
	seq_buf_puts(&state->pp_buf, "\n");
	return 1;
}
