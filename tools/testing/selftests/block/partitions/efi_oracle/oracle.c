// SPDX-License-Identifier: GPL-2.0
/*
 * Differential model driver: runs the real efi.c against an image file and
 * prints the same normalised shape the Rust harness prints. efi.c is
 * included into this translation unit so the driver can reach its static
 * force_gpt_fn() to model the 'gpt' kernel command line option.
 */
#include <ctype.h>

#include "check.h"
#include "efi.h"
#include "efi.c"

unsigned char *g_img;
size_t g_img_bytes;
sector_t model_capacity;
unsigned int model_ssz = 512;
sector_t model_alt_sector;
int model_alt_rc;

void *read_part_sector(struct parsed_partitions *state, sector_t n, Sector *p)
{
	size_t off;

	if (n >= model_capacity) {
		state->access_beyond_eod = true;
		p->v = NULL;
		return NULL;
	}
	off = (size_t)(n * SECTOR_SIZE);
	if (off + SECTOR_SIZE > g_img_bytes) {
		p->v = NULL;
		return NULL;
	}
	p->v = (struct folio *)1;
	return g_img + off;
}

static int model_alt(struct gendisk *disk, sector_t *sector)
{
	(void)disk;
	*sector = model_alt_sector;
	return model_alt_rc;
}

static struct block_device_operations model_fops;

static struct gendisk model_disk;

static void hexout(const unsigned char *b, size_t n)
{
	static const char hex[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < n; i++) {
		putchar(hex[b[i] >> 4]);
		putchar(hex[b[i] & 0x0f]);
	}
}

int main(int argc, char **argv)
{
	struct parsed_partitions *state;
	FILE *f;
	long sz;
	int ret, i, limit, force;
	int e;

	if (argc < 2) {
		fprintf(stderr, "usage: oracle <image> [capacity] [limit] [force_gpt] [ssz] [alt_sector]\n");
		return 2;
	}
	f = fopen(argv[1], "rb");
	if (!f)
		return 2;
	fseek(f, 0, SEEK_END);
	sz = ftell(f);
	fseek(f, 0, SEEK_SET);
	g_img = malloc((size_t)sz);
	if (!g_img)
		return 2;
	e = (int)fread(g_img, 1, (size_t)sz, f);
	(void)e;
	fclose(f);
	g_img_bytes = (size_t)sz;

	model_capacity = (sector_t)(sz / SECTOR_SIZE);
	limit = 256;
	force = 0;
	model_ssz = 512;
	if (argc > 2)
		model_capacity = strtoull(argv[2], NULL, 0);
	if (argc > 3)
		limit = atoi(argv[3]);
	if (argc > 4)
		force = atoi(argv[4]);
	if (argc > 5)
		model_ssz = (unsigned int)strtoul(argv[5], NULL, 0);
	if (argc > 6) {
		model_alt_sector = strtoull(argv[6], NULL, 0);
		model_fops.alternative_gpt_sector = model_alt;
	}

	state = calloc(1, sizeof(*state));
	if (!state)
		return 2;
	state->parts = calloc((size_t)limit, sizeof(state->parts[0]));
	if (!state->parts)
		return 2;
	state->limit = limit;
	model_disk.part0 = &(struct block_device){0};
	model_disk.fops = &model_fops;
	model_disk.queue = &(struct request_queue){0};
	state->disk = &model_disk;
	strcpy(state->name, "loop0");
	/* check_partition() prints the name, then turns a digit-ending name
	 * into "p" before any put_partition() call.
	 */
	seq_buf_printf(&state->pp_buf, " %s:", state->name);
	if (isdigit(state->name[strlen(state->name) - 1]))
		sprintf(state->name, "p");

	if (force)
		force_gpt_fn(NULL);

	ret = efi_partition(state);

	printf("ret %d\n", ret);
	printf("ppbuf ");
	hexout((const unsigned char *)state->pp_buf.buffer,
	       state->pp_buf.len < sizeof(state->pp_buf.buffer) ?
		       state->pp_buf.len : sizeof(state->pp_buf.buffer));
	putchar('\n');
	for (i = 1; i < limit; i++) {
		struct partition_meta_info *info = &state->parts[i].info;

		printf("p%d %llu %llu %d %d ", i,
		       (unsigned long long)state->parts[i].from,
		       (unsigned long long)state->parts[i].size,
		       state->parts[i].flags,
		       state->parts[i].has_info ? 1 : 0);
		hexout((const unsigned char *)info->uuid, sizeof(info->uuid));
		putchar(' ');
		hexout((const unsigned char *)info->volname,
		       sizeof(info->volname));
		putchar('\n');
	}
	free(state->parts);
	free(state);
	free(g_img);
	return 0;
}
