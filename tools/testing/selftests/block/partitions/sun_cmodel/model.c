// SPDX-License-Identifier: GPL-2.0
/*
 * Differential model driver: runs the real sun.c against an image file and
 * prints the same normalised shape the Rust harness prints.
 */
#include "check.h"

static unsigned char *g_img;
static size_t g_img_bytes;
static int g_printk_hit;

void *read_part_sector(struct parsed_partitions *state, sector_t n, Sector *p)
{
	size_t off = (size_t)n * 512;

	if (off + 512 > g_img_bytes)
		return NULL;
	p->v = (struct folio *)1;
	return g_img + off;
}

#include <stdarg.h>
int printk(const char *fmt, ...)
{
	va_list ap;

	g_printk_hit = 1;
	va_start(ap, fmt);
	fprintf(stderr, "PRINTK ");
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	return 0;
}

int main(int argc, char **argv)
{
	FILE *f;
	long sz;
	struct gendisk disk = { .disk_name = "loop0" };
	struct parsed_partitions state = { 0 };
	static struct model_part parts[256];
	int i, ret;

	if (argc < 2)
		return 2;
	f = fopen(argv[1], "rb");
	if (!f)
		return 2;
	fseek(f, 0, SEEK_END);
	sz = ftell(f);
	fseek(f, 0, SEEK_SET);
	g_img = malloc(sz);
	if (fread(g_img, 1, sz, f) != (size_t)sz)
		return 2;
	fclose(f);
	g_img_bytes = sz;

	/* core.c: state->name is copied from disk->disk_name before the parser
	 * list runs; the pp_buf markers use state->name. */
	snprintf(state.name, sizeof(state.name), "%s", disk.disk_name);
	state.disk = &disk;
	state.parts = parts;
	state.limit = 256;

	ret = sun_partition(&state);
	printf("ret %d\n", ret);
	if (g_printk_hit)
		printf("msg hit\n");
	printf("ppbuf %s\n", state.pp_buf.buffer);
	for (i = 1; i <= 8; i++) {
		if (parts[i].size != 0)
			printf("p%d %llu %llu %d\n", i,
			       (unsigned long long)parts[i].from,
			       (unsigned long long)parts[i].size,
			       parts[i].flags);
	}
	return 0;
}
