// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/msdos_rust_shim.c and the Rust AIX parser.
//
// The parser itself lives in aix_rust.rs; this file only adapts the kernel's
// sector cache and parsed_partitions state to the parser's callback
// interface and replays the event stream (header text, partitions, the
// "<name>" markers and the "not contiguous" diagnostics) in the exact order
// aix.c produces it. It is transitional scaffolding: once the parser owns
// the state type, this file and aix.c both go away.
#include <linux/kconfig.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "check.h"
#include "aix_rust.h"

/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead of
 * handing out a pointer that could outlive the sector.
 */
static bool aix_rust_read(void *ctx, u64 sector, u8 *out)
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

int aix_partition_rust(struct parsed_partitions *state)
{
	struct aix_rust_part *events;
	struct aix_lv_info *lvip;
	u8 *lvn, *pvd;
	size_t n = 0, i;
	int ret;

	/*
	 * The event buffer must hold one header event, at most 1016 ppe
	 * entries and at most limit warn events; limit + AIX_EVENT_SLACK
	 * covers that (see the bound in aix_rust.rs).
	 */
	events = kcalloc(state->limit + AIX_EVENT_SLACK, sizeof(*events),
			 GFP_KERNEL);
	if (!events)
		return -1;
	/*
	 * aix.c allocates lvn and pvd lazily inside the parse; allocating
	 * both up front only changes which allocation failure the parser
	 * sees, and rust_aix_parse() treats a NULL buffer exactly like the
	 * corresponding failed alloc_lvn()/alloc_pvd(), so no early bail is
	 * needed here.
	 */
	lvip = kzalloc_objs(struct aix_lv_info, state->limit);
	lvn = kmalloc(AIX_LVNAME_BYTES, GFP_KERNEL);
	pvd = kmalloc(AIX_PVD_SIZE, GFP_KERNEL);

	ret = rust_aix_parse(state, aix_rust_read, get_capacity(state->disk),
			     state->limit, lvip, lvn, pvd, events,
			     state->limit + AIX_EVENT_SLACK, &n);

	/*
	 * Replay the event stream in order. put_partition() reproduces the
	 * " nameN" text and the header/marker strings reproduce the
	 * seq_buf_printf() calls of aix.c, so pp_buf ends byte for byte
	 * identical; the diagnostic keeps the exact pr_warn() string of
	 * aix.c. The name arrays are NUL-terminated by the parser, which
	 * bounds the "%s" of the C code on images whose on-disk name lacks
	 * a terminator (aix.c over-reads there).
	 */
	for (i = 0; i < n; i++) {
		struct aix_rust_part *p = &events[i];

		switch (p->kind) {
		case AIX_KIND_PART:
			put_partition(state, p->number, p->from, p->size);
			seq_buf_printf(&state->pp_buf, " <%s>\n", p->name);
			break;
		case AIX_KIND_WARN: {
			char tmp[sizeof(p->name)];

			snprintf(tmp, sizeof(tmp), "%s", p->name);
			pr_warn("partition %s (%u pp's found) is not contiguous\n", tmp,
				(unsigned int)p->pps_found);
			break;
		}
		case AIX_KIND_HDR_VERSION:
			seq_buf_printf(&state->pp_buf,
				       " AIX LVM header version %u found\n",
				       (unsigned int)p->from);
			break;
		case AIX_KIND_HDR_UNSUPPORTED:
			seq_buf_printf(&state->pp_buf,
				       " unsupported AIX LVM version %d found\n",
				       (int)p->from);
			break;
		}
	}

	kfree(events);
	kfree(lvip);
	kfree(lvn);
	kfree(pvd);
	if (ret == -3)
		/*
		 * Entry buffer exhausted: unreachable by the cap bound above,
		 * but a truncated table must never be claimed as recognised.
		 */
		return 0;
	return ret;
}
