// SPDX-License-Identifier: GPL-2.0
/*
 * Differential model driver: runs the real ibm.c against an image file and
 * prints the same normalised shape the Rust harness prints.
 */
#include "check.h"
#include <asm/dasd.h>
#include <asm/ebcdic.h>
#include <linux/dasd_mod.h>
#include <linux/module.h>

/* oracle_memcpy itself must use the real memcpy, not the interposition. */
#undef memcpy

static unsigned char *g_img;
static size_t g_img_bytes;
static sector_t g_capacity;

unsigned short model_blocksize = 512;
sector_t model_nr_sectors;
sector_t model_start_sect;

static unsigned int g_cu_type, g_dev_type, g_label_block, g_format;
static char g_type4[4];
static unsigned char g_kind4;
static int g_fn_rc;
static int g_getgeo_rc;
static int g_have_info;
static unsigned short g_heads = 15;
static unsigned char g_sectors = 63;
static unsigned short g_cylinders;

static int model_getgeo(struct gendisk *disk, struct hd_geometry *geo)
{
	(void)disk;
	geo->heads = (unsigned char)g_heads;
	geo->sectors = g_sectors;
	geo->cylinders = g_cylinders;
	return g_getgeo_rc;
}

static int model_biodasdinfo(struct gendisk *disk, dasd_information2_t *info)
{
	(void)disk;
	info->cu_type = g_cu_type;
	info->dev_type = g_dev_type;
	info->label_block = g_label_block;
	info->format = g_format;
	memcpy(info->type, g_type4, sizeof(g_type4));
	info->next_byte = g_kind4;
	return g_fn_rc;
}

void *symbol_get(void *sym)
{
	(void)sym;
	return g_have_info ? (void *)model_biodasdinfo : NULL;
}

int dasd_biodasdinfo(struct gendisk *disk, dasd_information2_t *info)
{
	/*
	 * Never called: symbol_get() is stubbed above. Defined so ibm.c's
	 * symbol_get(dasd_biodasdinfo) has an address to take.
	 */
	(void)disk;
	(void)info;
	return 1;
}

void symbol_put(void *sym)
{
	(void)sym;
}

static void swap2(unsigned char *b)
{
	unsigned char t = b[0];

	b[0] = b[1];
	b[1] = t;
}

static void swap4(unsigned char *b)
{
	unsigned char t0 = b[0], t1 = b[1];

	b[0] = b[3];
	b[1] = b[2];
	b[2] = t1;
	b[3] = t0;
}

static void swap8(unsigned char *b)
{
	unsigned char t;
	int i;

	for (i = 0; i < 4; i++) {
		t = b[i];
		b[i] = b[7 - i];
		b[7 - i] = t;
	}
}

/*
 * Field offsets follow arch/s390/include/uapi/asm/vtoc.h (the label union
 * and struct vtoc_format1_label). The member is chosen by the EBCDIC type
 * string at the start of the label, exactly the member find_label() will
 * read after get_label_by_type() matched it; a label whose type matches
 * nothing gets no swaps because ibm.c reads no field of it either.
 */
void *oracle_memcpy(void *dst, const void *src, size_t n)
{
	unsigned char *d = dst;
	const unsigned char *s = src;

	if (n == 88) {
		if (memcmp(s, "\xe5\xd6\xd3\xf1", 4) == 0) {
			/* VOL1: struct vtoc_volume_label_cdl. */
			memcpy(d, s, n);
			swap2(d + 15);	/* vtoc.cc */
			swap2(d + 17);	/* vtoc.hh */
			return dst;
		}
		if (memcmp(s, "\xd3\xd5\xe7\xf1", 4) == 0) {
			/* LNX1: struct vtoc_volume_label_ldl. */
			memcpy(d, s, n);
			swap8(d + 80);	/* formatted_blocks */
			return dst;
		}
		if (memcmp(s, "\xc3\xd4\xe2\xf1", 4) == 0) {
			/* CMS1: struct vtoc_cms_label. */
			memcpy(d, s, n);
			swap4(d + 12);	/* block_size */
			swap4(d + 28);	/* block_count */
			swap4(d + 52);	/* disk_offset */
			return dst;
		}
		memcpy(d, s, n);
		return dst;
	}
	if (n == 140) {
		/* struct vtoc_format1_label. */
		memcpy(d, s, n);
		swap2(d + 107);	/* DS1EXT1.llimit.cc */
		swap2(d + 109);	/* DS1EXT1.llimit.hh */
		swap2(d + 111);	/* DS1EXT1.ulimit.cc */
		swap2(d + 113);	/* DS1EXT1.ulimit.hh */
		return dst;
	}
	return memcpy(d, s, n);
}

void *read_part_sector(struct parsed_partitions *state, sector_t n, Sector *p)
{
	size_t off = (size_t)n * 512;

	/* read_part_sector(): beyond end of device fails first. */
	if (n >= g_capacity) {
		state->access_beyond_eod = true;
		return NULL;
	}
	if (off + 512 > g_img_bytes)
		return NULL;
	p->v = (struct folio *)1;
	return g_img + off;
}

void *kmalloc(size_t n, int flags)
{
	(void)flags;
	return malloc(n);
}

void kfree(void *p)
{
	free(p);
}

int main(int argc, char **argv)
{
	FILE *f;
	long sz;
	struct gendisk disk = { .disk_name = "loop0" };
	struct block_device bdev = { 0 };
	struct block_device_operations fops = { .getgeo = model_getgeo };
	struct parsed_partitions state = { 0 };
	struct model_part *parts;
	int i, ret;

	if (argc < 2)
		return 2;
	f = fopen(argv[1], "rb");
	if (!f)
		return 2;
	fseek(f, 0, SEEK_END);
	sz = ftell(f);
	fseek(f, 0, SEEK_SET);
	g_img = malloc((size_t)sz);
	if (fread(g_img, 1, (size_t)sz, f) != (size_t)sz)
		return 2;
	fclose(f);
	g_img_bytes = (size_t)sz;

	g_capacity = g_img_bytes / 512;
	state.limit = 256;
	if (argc > 2)
		g_capacity = (sector_t)strtoull(argv[2], NULL, 0);
	if (argc > 3)
		state.limit = atoi(argv[3]);
	model_nr_sectors = g_capacity;
	if (argc > 4)
		model_blocksize = (unsigned short)strtoul(argv[4], NULL, 0);
	if (argc > 5)
		model_nr_sectors = (sector_t)strtoull(argv[5], NULL, 0);
	if (argc > 6)
		g_heads = (unsigned short)strtoul(argv[6], NULL, 0);
	if (argc > 7)
		g_sectors = (unsigned char)strtoul(argv[7], NULL, 0);
	if (argc > 8)
		g_cylinders = (unsigned short)strtoul(argv[8], NULL, 0);
	if (argc > 16) {
		g_have_info = 1;
		g_cu_type = (unsigned int)strtoul(argv[9], NULL, 0);
		g_dev_type = (unsigned int)strtoul(argv[10], NULL, 0);
		g_label_block = (unsigned int)strtoul(argv[11], NULL, 0);
		g_format = (unsigned int)strtoul(argv[12], NULL, 0);
		memcpy(g_type4, argv[13], 4);
		g_kind4 = (unsigned char)strtoul(argv[14], NULL, 0);
		g_fn_rc = atoi(argv[15]);
		g_getgeo_rc = atoi(argv[16]);
	} else {
		g_getgeo_rc = 0;
	}

	parts = calloc((size_t)state.limit, sizeof(*parts));

	/*
	 * core.c: state->name is copied from disk->disk_name and pp_buf starts
	 * with " %s:" before the parser list runs.
	 */
	snprintf(state.name, sizeof(state.name), "%s", disk.disk_name);
	state.disk = &disk;
	disk.part0 = &bdev;
	disk.fops = &fops;
	state.parts = parts;
	seq_buf_printf(&state.pp_buf, " %s:", state.name);

	ret = ibm_partition(&state);
	printf("ret %d\n", ret);
	/* Hex-encode the pp_buf bytes up to the first NUL (the printk() view),
	 * so volume names with arbitrary bytes survive the comparison instead
	 * of being mangled by a text decode. */
	printf("ppbuf-hex ");
	for (i = 0; i < (int)sizeof(state.pp_buf.buffer)
		     && state.pp_buf.buffer[i] != '\0'; i++)
		printf("%02x", (unsigned char)state.pp_buf.buffer[i]);
	printf("\n");
	for (i = 1; i < state.limit; i++) {
		if (parts[i].size != 0)
			printf("p%d %llu %llu\n", i,
			       (unsigned long long)parts[i].from,
			       (unsigned long long)parts[i].size);
	}
	free(parts);
	free(g_img);
	return 0;
}
