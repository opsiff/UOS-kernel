// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust Mac partition parser.
//
// The parser itself lives in mac_rust.rs; this file only adapts the kernel's
// sector cache and parsed_partitions state to the parser's callback interface.
// It is transitional scaffolding: once the parser owns the state type, this
// file and mac.c both go away.
#include <linux/kconfig.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "check.h"
#include "mac_rust.h"

#ifdef CONFIG_PPC_PMAC
#include <asm/machdep.h>

/*
 * The Rust side cannot expand machine_is(), so the powermac check lives here
 * and is compiled only when the platform code exists. The parser declares the
 * helper unconditionally and calls it only under cfg(CONFIG_PPC_PMAC), the
 * same gate mac.c uses.
 */
bool mac_partition_rust_is_powermac(void)
{
	return machine_is(powermac);
}
#endif

/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead of
 * handing out a pointer that could outlive the sector.
 */
static bool mac_rust_read(void *ctx, u64 sector, u8 *out)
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

int mac_partition_rust(struct parsed_partitions *state)
{
	struct rust_mac_part *parts;
	size_t n = 0, i;
	int ret;

	parts = kcalloc(state->limit, sizeof(*parts), GFP_KERNEL);
	if (!parts)
		return -1;

	ret = rust_mac_parse(state, mac_rust_read, state->limit,
			     state->disk->part0->bd_dev, parts, state->limit, &n);
	if (ret != 1 && ret != -4) {
		kfree(parts);
		return ret;
	}
	if (ret == -4) {
		/*
		 * A read failed inside the partition loop. mac.c has already
		 * written the " [mac]" marker and the entries parsed so far,
		 * so replay them without the trailing newline and fail the
		 * same way. A later parser may claim the disk and print this
		 * buffer, so the partial text must match bit for bit.
		 */
		seq_buf_puts(&state->pp_buf, " [mac]");
		for (i = 0; i < n; i++) {
			struct rust_mac_part *p = &parts[i];

			put_partition(state, p->number, p->from, p->size);
			state->parts[p->number].flags = p->flags;
		}
		kfree(parts);
		return -1;
	}

	/*
	 * Reproduce the pp_buf text of mac_partition() exactly: the " [mac]"
	 * marker, one put_partition() call per entry, then the trailing
	 * newline. Getting this wrong glues the next printk onto the
	 * partition list.
	 */
	seq_buf_puts(&state->pp_buf, " [mac]");
	for (i = 0; i < n; i++) {
		struct rust_mac_part *p = &parts[i];

		put_partition(state, p->number, p->from, p->size);
		/*
		 * mac.c writes the flag right after put_partition() and does
		 * not guard it; number <= state->limit - 1 because the parser
		 * caps blocks_in_map at limit - 1, so the write is always in
		 * range.
		 */
		state->parts[p->number].flags = p->flags;
	}
	kfree(parts);
	seq_buf_puts(&state->pp_buf, "\n");
	return 1;
}
