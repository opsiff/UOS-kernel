// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust Amiga parser.
//
// The parser itself lives in amiga_rust.rs; this file only adapts the
// kernel's sector cache and parsed_partitions state to the parser's callback
// interface, and replays the parser's diagnostics with the exact pr_err and
// pr_warn formats amiga.c uses so dmesg stays identical. It is transitional
// scaffolding: once the parser owns the state type, this file and amiga.c
// both go away.
#include <linux/kconfig.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>

#include "check.h"
#include "amiga_rust.h"

/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead of
 * handing out a pointer that could outlive the sector.
 */
static bool amiga_rust_read(void *ctx, u64 sector, u8 *out)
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

int amiga_partition_rust(struct parsed_partitions *state)
{
	struct amiga_rust_part parts[16];
	struct amiga_rust_msg *msgs;
	size_t n = 0, m = 0, i;
	bool rdb_found = false;
	u32 blksize = 0;
	int ret;

	msgs = kcalloc(AMIGA_RUST_MSG_CAP, sizeof(*msgs), GFP_KERNEL);
	if (!msgs)
		return -1;

	ret = rust_amiga_parse(state, amiga_rust_read, parts, 16, msgs,
			       AMIGA_RUST_MSG_CAP, &n, &m, &rdb_found, &blksize);
	if (ret == -3) {
		/*
		 * Entry or message buffer exhausted. The format caps both
		 * (16 partitions, 65 messages worst case), so this is
		 * unreachable, but a truncated table must never be claimed
		 * as recognised.
		 */
		kfree(msgs);
		return 0;
	}

	/*
	 * Replay the diagnostics in the order the parser produced them, with
	 * the exact pr_err/pr_warn formats of amiga.c. The parser cannot
	 * print (parsed_partitions and the pr_* surface are opaque to it), so
	 * the parameterised formats live here and the parser only supplies
	 * the values; several of them carry the wrapped overflow operands,
	 * which only the parser has seen.
	 */
	for (i = 0; i < m; i++) {
		struct amiga_rust_msg *g = &msgs[i];

		switch (g->kind) {
		case AMIGA_MSG_RDB_READ_FAIL:
			pr_err("Dev %s: unable to read RDB block %llu\n",
			       state->disk->disk_name, g->a);
			break;
		case AMIGA_MSG_TRASHED:
			pr_err("Trashed word at 0xd0 in block %llu ignored in checksum calculation\n",
			       g->a);
			break;
		case AMIGA_MSG_BAD_CSUM:
			pr_err("Dev %s: RDB in block %llu has bad checksum\n",
			       state->disk->disk_name, g->a);
			break;
		case AMIGA_MSG_OVF_PART_BLOCK:
			pr_err("Dev %s: overflow calculating partition block %llu! Skipping partitions %u and beyond\n",
			       state->disk->disk_name, g->a, g->p);
			break;
		case AMIGA_MSG_PART_READ_FAIL:
			pr_err("Dev %s: unable to read partition block %llu\n",
			       state->disk->disk_name, g->a);
			break;
		case AMIGA_MSG_HS_OV:
			pr_err("Dev %s: heads*sects %u overflows u32, skipping partition!\n",
			       state->disk->disk_name, (u32)g->a);
			break;
		case AMIGA_MSG_CYL_WARN:
			pr_warn("Dev %s: cylblk %u > rdb_CylBlocks %u!\n",
				state->disk->disk_name, (u32)g->a, (u32)g->b);
			break;
		case AMIGA_MSG_BPC_OV:
			pr_err("Dev %s: partition %u bytes per cyl. overflows u32, skipping partition!\n",
			       state->disk->disk_name, g->p);
			break;
		case AMIGA_MSG_NEED_64:
			pr_warn("Dev %s: partition %u (%llu-%llu) needs 64 bit device support!\n",
				state->disk->disk_name, g->p, g->a, g->b);
			break;
		case AMIGA_MSG_NEED_LBD:
			pr_err("Dev %s: partition %u (%llu-%llu) needs LBD device support, skipping partition!\n",
			       state->disk->disk_name, g->p, g->a, g->b);
			break;
		}
	}

	/*
	 * Reproduce the pp_buf text of amiga_partition() exactly, including on
	 * the non-1 returns: amiga.c writes the RDSK header right after the
	 * RDB block was found, and check_partition() hands the polluted pp_buf
	 * to the next parser on ret 0 or -1, so the text must be written even
	 * when this parser does not claim the disk. The trailing newline is
	 * only written after a found RDB: the scan-failure path of amiga.c
	 * jumps over it. blksize is unsigned in amiga.c, so the multiplication
	 * wraps at u32 before %d prints it as int.
	 */
	if (rdb_found) {
		seq_buf_printf(&state->pp_buf, " RDSK (%d)",
			       (int)(blksize * 512U));
		for (i = 0; i < n; i++) {
			struct amiga_rust_part *p = &parts[i];

			put_partition(state, p->number, p->from, p->size);
			if (p->dostype[3] < ' ')
				seq_buf_printf(&state->pp_buf,
					       " (%c%c%c^%c)",
					       p->dostype[0], p->dostype[1],
					       p->dostype[2],
					       p->dostype[3] + '@');
			else
				seq_buf_printf(&state->pp_buf,
					       " (%c%c%c%c)",
					       p->dostype[0], p->dostype[1],
					       p->dostype[2], p->dostype[3]);
			seq_buf_printf(&state->pp_buf, "(res %d spb %d)",
				       p->res, p->spb);
		}
		/*
		 * amiga.c writes the trailing newline after the partition
		 * loop; the chain read failure jumps over it with goto
		 * rdb_done, so it is only written when the loop finished
		 * normally. -1 comes exclusively from the two read failures.
		 */
		if (ret != -1)
			seq_buf_puts(&state->pp_buf, "\n");
	}
	kfree(msgs);
	return ret;
}
