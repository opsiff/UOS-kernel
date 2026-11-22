// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust IBM DASD label parser.
//
// The parser itself lives in ibm_rust.rs; this file only adapts the kernel's
// sector cache, hd_geometry and dasd_information2_t state to the parser's
// callback interface and replays the event stream in the exact order ibm.c
// produces it. It is transitional scaffolding: once the parser owns the
// state type, this file and ibm.c both go away. The allocation and
// getgeo/symbol_get sequence mirrors ibm_partition() so every early-exit
// path returns 0 with no output, exactly like the C code.
#include <linux/kconfig.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/dasd_mod.h>
#include <asm/dasd.h>
#include <asm/ebcdic.h>

#include "check.h"
#include "ibm_rust.h"

/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead of
 * handing out a pointer that could outlive the sector.
 */
static bool ibm_rust_read(void *ctx, u64 sector, u8 *out)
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

int ibm_partition_rust(struct parsed_partitions *state)
{
	int (*fn)(struct gendisk *disk, dasd_information2_t *info);
	struct gendisk *disk = state->disk;
	struct block_device *bdev = disk->part0;
	struct ibm_rust_part *events;
	struct ibm_rust_dasd_info dinfo;
	dasd_information2_t *info;
	struct hd_geometry *geo;
	u8 *label;
	int blocksize, res;
	sector_t nr_sectors;
	size_t n = 0, i;

	res = 0;
	if (!disk->fops->getgeo)
		goto out_exit;
	fn = symbol_get(dasd_biodasdinfo);
	blocksize = bdev_logical_block_size(bdev);
	if (blocksize <= 0)
		goto out_symbol;
	nr_sectors = bdev_nr_sectors(bdev);
	if (nr_sectors == 0)
		goto out_symbol;
	info = kmalloc_obj(dasd_information2_t);
	if (info == NULL)
		goto out_symbol;
	geo = kmalloc_obj(struct hd_geometry);
	if (geo == NULL)
		goto out_nogeo;
	label = kmalloc(IBM_LABEL_UNION_SIZE, GFP_KERNEL);
	if (label == NULL)
		goto out_nolab;
	/*
	 * The event buffer must hold one header event, at most limit part
	 * events and one newline; limit + IBM_EVENT_SLACK covers that (see
	 * the bound in ibm_rust.rs). An allocation failure here has no C
	 * counterpart, so it reports -1 like the other parser shims.
	 */
	events = kcalloc(state->limit + IBM_EVENT_SLACK, sizeof(*events),
			 GFP_KERNEL);
	if (!events) {
		res = -1;
		goto out_noevt;
	}
	/* set start if not filled by getgeo function e.g. virtblk */
	geo->start = get_start_sect(bdev);
	if (disk->fops->getgeo(disk, geo))
		goto out_freeall;
	if (!fn || fn(disk, info)) {
		kfree(info);
		info = NULL;
	}
	if (info) {
		dinfo.cu_type = info->cu_type;
		dinfo.dev_type = info->dev_type;
		dinfo.label_block = info->label_block;
		dinfo.format = info->format;
		memcpy(dinfo.kind, info->type, sizeof(info->type));
		/*
		 * The strcmp(info->type, "ECKD") of ibm.c reads the byte that
		 * follows the four-byte type field; copy it so the Rust side
		 * matches bit for bit.
		 */
		dinfo.kind[4] = *((const u8 *)info->type + sizeof(info->type));
	}

	res = rust_ibm_parse(state, ibm_rust_read, geo->heads, geo->sectors,
			     geo->cylinders, blocksize, nr_sectors,
			     state->limit, info ? &dinfo : NULL, label, events,
			     state->limit + IBM_EVENT_SLACK, &n);

	/*
	 * Replay the event stream in order. put_partition() reproduces the
	 * " nameN" text and the header/marker strings reproduce the
	 * seq_buf_printf() calls of ibm.c, so pp_buf ends byte for byte
	 * identical. The name arrays are NUL-terminated by the parser, which
	 * bounds the "%8s" of the C code on images whose on-disk name lacks a
	 * terminator.
	 */
	for (i = 0; i < n; i++) {
		struct ibm_rust_part *p = &events[i];

		switch (p->kind) {
		case IBM_EVT_HEADER_VOL1:
			seq_buf_printf(&state->pp_buf, "VOL1/%8s:", p->name);
			break;
		case IBM_EVT_HEADER_LNX1:
			seq_buf_printf(&state->pp_buf, "LNX1/%8s:", p->name);
			break;
		case IBM_EVT_HEADER_CMS1:
			seq_buf_printf(&state->pp_buf, "CMS1/%8s:", p->name);
			break;
		case IBM_EVT_HEADER_CMS1_MDSK:
			seq_buf_printf(&state->pp_buf, "CMS1/%8s(MDSK):",
				       p->name);
			break;
		case IBM_EVT_NONL:
			seq_buf_puts(&state->pp_buf, "(nonl)");
			break;
		case IBM_EVT_PART:
			put_partition(state, p->number, p->from, p->size);
			break;
		case IBM_EVT_NL:
			seq_buf_puts(&state->pp_buf, "\n");
			break;
		}
	}
	if (res == -3)
		/*
		 * Entry buffer exhausted: unreachable by the cap bound above,
		 * but a truncated table must never be claimed as recognised.
		 */
		res = 0;

out_freeall:
	kfree(events);
out_noevt:
	kfree(label);
out_nolab:
	kfree(geo);
out_nogeo:
	kfree(info);
out_symbol:
	if (fn)
		symbol_put(dasd_biodasdinfo);
out_exit:
	return res;
}
