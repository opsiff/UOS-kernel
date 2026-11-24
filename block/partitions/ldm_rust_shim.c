// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust LDM dynamic disk parser.
//
// The parser itself lives in ldm_rust.rs; this file only adapts the kernel's
// sector cache and parsed_partitions state to the parser's callback
// interface, replays the "[LDM]" marker, the put_partition() calls and the
// trailing newline in the exact order ldm.c produces them, and forwards the
// diagnostics with the level and function name ldm.c's _ldm_printk() would
// have used.  It is transitional scaffolding: once the parser owns the
// state type, this file and ldm.c both go away.
#include <linux/kconfig.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "check.h"
#include "ldm_rust.h"

/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead
 * of handing out a pointer that could outlive the sector.
 */
static bool ldm_rust_read(void *ctx, u64 sector, u8 *out)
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

/*
 * ldm.c's ldm_crit()/ldm_error()/ldm_info()/ldm_debug() map onto these
 * levels; the parser passes the C __func__ name it would have logged with,
 * so the "%s%s(): %pV" lines stay identical.
 */
static const char *const ldm_rust_levels[] = {
	KERN_CRIT, KERN_ERR, KERN_INFO, KERN_DEBUG
};

static void ldm_rust_log(void *ctx, int level, const char *func,
			 const char *msg)
{
	if (level < 0 || level >= ARRAY_SIZE(ldm_rust_levels))
		level = LDM_RUST_ERR;
	printk("%s%s(): %s\n", ldm_rust_levels[level], func, msg);
}

int ldm_partition_rust(struct parsed_partitions *state)
{
	struct ldm_rust_part *parts;
	size_t n = 0, i;
	int ret;

	/*
	 * The parser emits at most one entry per data partition and
	 * put_partition() silently drops entries at or beyond state->limit,
	 * so capping the buffer at state->limit reproduces ldm.c's behaviour
	 * exactly.  An allocation failure here has no C counterpart, so it
	 * reports -1 like the other parser shims.
	 */
	parts = kcalloc(state->limit, sizeof(*parts), GFP_KERNEL);
	if (!parts)
		return -1;

	ret = rust_ldm_parse(state, ldm_rust_read, ldm_rust_log,
			     get_capacity(state->disk),
			     IS_ENABLED(CONFIG_LDM_DEBUG), parts,
			     state->limit, &n);
	if (ret == 1) {
		/* ldm_create_data_partitions() prints the marker first. */
		seq_buf_puts(&state->pp_buf, " [LDM]");
		for (i = 0; i < n; i++) {
			struct ldm_rust_part *p = &parts[i];

			put_partition(state, i + 1, p->from, p->size);
		}
		seq_buf_puts(&state->pp_buf, "\n");
	}
	kfree(parts);
	return ret;
}
