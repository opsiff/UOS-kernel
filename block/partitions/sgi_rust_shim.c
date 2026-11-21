// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust SGI disk label parser.
//
// The parser itself lives in sgi_rust.rs; this file only adapts the kernel's
// sector cache and parsed_partitions state to the parser's callback interface,
// the same way msdos_rust_shim.c does for the MS-DOS parser. It is
// transitional scaffolding: once the parser owns the state type, this file
// and sgi.c both go away.
#include <linux/kconfig.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "check.h"
#include "sgi_rust.h"

/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead of
 * handing out a pointer that could outlive the sector.
 */
static bool sgi_rust_read(void *ctx, u64 sector, u8 *out)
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

int sgi_partition_rust(struct parsed_partitions *state)
{
	struct sgi_rust_part *parts;
	size_t n = 0, i;
	int ret;

	parts = kcalloc(state->limit, sizeof(*parts), GFP_KERNEL);
	if (!parts)
		return -1;

	ret = rust_sgi_parse(state, sgi_rust_read, state->limit, parts,
			     state->limit, &n);
	if (ret == -2) {
		/*
		 * The same warning sgi.c prints on a corrupt checksum; the
		 * disk is then handed to the next parser.
		 */
		printk(KERN_WARNING
		       "Dev %s SGI disklabel: csum bad, label corrupted\n",
		       state->disk->disk_name);
		kfree(parts);
		return 0;
	}
	if (ret != 1) {
		kfree(parts);
		return ret;
	}

	/*
	 * The label holds at most 16 slots and state->limit is always
	 * DISK_MAX_PARTS, so the number check below only guards the flags
	 * write, mirroring the defensive guard used by the MS-DOS shim.
	 */
	for (i = 0; i < n; i++) {
		struct sgi_rust_part *p = &parts[i];

		put_partition(state, p->number, p->from, p->size);
		if (p->number < state->limit)
			state->parts[p->number].flags = p->flags;
	}
	seq_buf_puts(&state->pp_buf, "\n");
	kfree(parts);
	return 1;
}
