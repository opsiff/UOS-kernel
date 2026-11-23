// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust EFI GPT parser.
//
// The parser itself lives in efi_rust.rs; this file only adapts the
// kernel's sector cache, the block device state and the pr_warn stream to
// the parser's callback interface, the same way msdos_rust_shim.c does for
// the MS-DOS parser. It is transitional scaffolding: once the parser owns
// the state type, this file and efi.c both go away. efi.c stays untouched
// as the CONFIG_RUST=n fallback, so the 'gpt' __setup entry below is the
// only copy when the Rust parser is selected.
#include <linux/kconfig.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/math64.h>

#include "check.h"
#include "efi_rust.h"

/* The 'gpt' kernel command line option of efi.c. Only one of efi.c and
 * this file is built per configuration, so the __setup entry is registered
 * exactly once. Not __initdata because reloading the partition tables
 * happens after init too, like the C copy.
 */
static int force_gpt;
static int __init force_gpt_fn(char *str)
{
	force_gpt = 1;
	return 1;
}
__setup("gpt", force_gpt_fn);

/* The parser only needs 512-byte sectors, so copy out of the folio instead
 * of handing out a pointer that could outlive the sector.
 */
static bool efi_rust_read(void *ctx, u64 sector, u8 *out)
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

static void *efi_rust_alloc(void *ctx, size_t size)
{
	(void)ctx;
	return kmalloc(size, GFP_KERNEL);
}

static void efi_rust_free(void *ctx, void *p)
{
	(void)ctx;
	kfree(p);
}

/* The fops callback, called by the parser at the same point efi.c calls
 * it: only when force_gpt is set and the alternate header was not found
 * yet.
 */
static int efi_rust_alt_sector(void *disk, u64 *sector)
{
	struct gendisk *gd = disk;
	sector_t s;
	int err;

	err = gd->fops->alternative_gpt_sector(gd, &s);
	if (!err)
		*sector = s;
	return err;
}

/* One pr_warn site of efi.c per code; the strings are copied verbatim so
 * the kernel log stays byte for byte what the C parser prints.
 */
static void efi_rust_warn(void *ctx, u32 code, u64 a, u64 b)
{
	(void)ctx;
	switch (code) {
	case 1:
		pr_warn("GPT:Primary header LBA != Alt. header alternate_lba\n");
		pr_warn("GPT:%lld != %lld\n",
			(unsigned long long)a, (unsigned long long)b);
		break;
	case 2:
		pr_warn("GPT:Primary header alternate_lba != Alt. header my_lba\n");
		pr_warn("GPT:%lld != %lld\n",
			(unsigned long long)a, (unsigned long long)b);
		break;
	case 3:
		pr_warn("GPT:first_usable_lbas don't match.\n");
		pr_warn("GPT:%lld != %lld\n",
			(unsigned long long)a, (unsigned long long)b);
		break;
	case 4:
		pr_warn("GPT:last_usable_lbas don't match.\n");
		pr_warn("GPT:%lld != %lld\n",
			(unsigned long long)a, (unsigned long long)b);
		break;
	case 5:
		pr_warn("GPT:disk_guids don't match.\n");
		break;
	case 6:
		pr_warn("GPT:num_partition_entries don't match: "
			"0x%x != 0x%x\n",
			(unsigned int)a, (unsigned int)b);
		break;
	case 7:
		pr_warn("GPT:sizeof_partition_entry values don't match: "
			"0x%x != 0x%x\n",
			(unsigned int)a, (unsigned int)b);
		break;
	case 8:
		pr_warn("GPT:partition_entry_array_crc32 values don't match: "
			"0x%x != 0x%x\n",
			(unsigned int)a, (unsigned int)b);
		break;
	case 9:
		pr_warn("GPT:Primary header thinks Alt. header is not at the end of the disk.\n");
		pr_warn("GPT:%lld != %lld\n",
			(unsigned long long)a, (unsigned long long)b);
		break;
	case 10:
		pr_warn("GPT:Alternate GPT header not at the end of the disk.\n");
		pr_warn("GPT:%lld != %lld\n",
			(unsigned long long)a, (unsigned long long)b);
		break;
	case 11:
		pr_warn("GPT: Use GNU Parted to correct GPT errors.\n");
		break;
	case 12:
		pr_warn("Alternate GPT is invalid, using primary GPT.\n");
		break;
	case 13:
		pr_warn("Primary GPT is invalid, using alternate GPT.\n");
		break;
	}
}

int efi_partition_rust(struct parsed_partitions *state)
{
	struct efi_rust_part *parts;
	struct gendisk *disk = state->disk;
	unsigned int ssz;
	u64 scale, lastlba, total_sectors;
	int ret;
	size_t n = 0, i;

	parts = kcalloc(state->limit, sizeof(*parts), GFP_KERNEL);
	if (!parts)
		return -1;

	/* The parameters efi_partition() reads off the gendisk. */
	ssz = queue_logical_block_size(disk->queue);
	scale = ssz / 512;
	lastlba = div_u64(bdev_nr_bytes(disk->part0), ssz) - 1;
	total_sectors = get_capacity(disk);

	ret = rust_efi_parse(state, efi_rust_read, efi_rust_alloc,
			     efi_rust_free, efi_rust_warn,
			     (force_gpt && disk->fops->alternative_gpt_sector) ?
				     efi_rust_alt_sector : NULL,
			     disk, force_gpt, scale, ssz, total_sectors,
			     lastlba, KMALLOC_MAX_SIZE, state->limit,
			     parts, state->limit, &n);
	if (ret != 1) {
		kfree(parts);
		return ret;
	}

	/*
	 * Replay the event stream in order. put_partition() reproduces the
	 * " nameN" text and the trailing newline reproduces the
	 * seq_buf_puts() of efi.c, so pp_buf ends byte for byte identical.
	 * The uuid and volname arrays are NUL-terminated by the parser.
	 */
	for (i = 0; i < n; i++) {
		struct efi_rust_part *p = &parts[i];

		put_partition(state, p->number, p->from, p->size);
		if (p->number < state->limit) {
			state->parts[p->number].flags = p->flags;
			if (p->has_info) {
				struct partition_meta_info *info;

				info = &state->parts[p->number].info;
				memcpy(info->uuid, p->uuid,
				       PARTITION_META_INFO_UUIDLTH);
				memcpy(info->volname, p->volname,
				       PARTITION_META_INFO_VOLNAMELTH);
				state->parts[p->number].has_info = true;
			}
		}
	}
	kfree(parts);
	seq_buf_puts(&state->pp_buf, "\n");
	return 1;
}
