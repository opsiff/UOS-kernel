// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust OSF/1 parser.
//
// The parser itself lives in osf_rust.rs; this file only adapts the kernel's
// sector cache and parsed_partitions state to the parser's callback interface.
// It is transitional scaffolding: once the parser owns the state type, this
// file and osf.c both go away.
#include <linux/kconfig.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "check.h"
#include "osf_rust.h"

/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead of
 * handing out a pointer that could outlive the sector.
 */
static bool osf_rust_read(void *ctx, u64 sector, u8 *out)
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

int osf_partition_rust(struct parsed_partitions *state)
{
	struct rust_osf_part *parts;
	size_t n = 0, i;
	int ret;

	parts = kcalloc(state->limit, sizeof(*parts), GFP_KERNEL);
	if (!parts)
		return -1;

	ret = rust_osf_parse(state, osf_rust_read, state->limit, parts,
			     state->limit, &n);
	if (ret != 1) {
		kfree(parts);
		/*
		 * osf.c owns the whole format, so there is no hand-off to fall
		 * back on. A negative return is either -1 (sector 0 unreadable)
		 * or -3 (entry buffer exhausted, unreachable here because the
		 * label carries at most MAX_OSF_PARTITIONS entries and the
		 * buffer holds state->limit of them).
		 */
		return ret;
	}

	/*
	 * state->next is intentionally not updated: nothing reads it after the
	 * parser returns (core.c), and osf.c never touched it either.
	 */

	/*
	 * Reproduce the pp_buf text of osf_partition() exactly: one " nameN"
	 * per emitted partition, then the newline that closes the kernel log
	 * line for this disk.
	 */
	for (i = 0; i < n; i++)
		put_partition(state, parts[i].number, parts[i].from,
			      parts[i].size);
	seq_buf_puts(&state->pp_buf, "\n");
	kfree(parts);
	return 1;
}
