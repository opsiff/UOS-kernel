// SPDX-License-Identifier: GPL-2.0
/*
 * Differential model driver: runs the real aix.c against an image file and
 * prints the same normalised shape the Rust harness prints.
 */
#include "check.h"

static unsigned char *g_img;
static size_t g_img_bytes;
static sector_t g_capacity;

void *read_part_sector(struct parsed_partitions *state, sector_t n, Sector *p)
{
	size_t off = (size_t)n * 512;

	if (off + 512 > g_img_bytes)
		return NULL;
	p->v = (struct folio *)1;
	return g_img + off;
}

sector_t get_capacity(const struct gendisk *disk)
{
	return g_capacity;
}

void *kmalloc(size_t n, int flags)
{
	return malloc(n);
}

void *kzalloc(size_t n, int flags)
{
	return calloc(1, n);
}

void kfree(void *p)
{
	free(p);
}

int printk(const char *fmt, ...)
{
	va_list ap;

	fputs("PRINTK ", stdout);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	return 0;
}

int main(int argc, char **argv)
{
	FILE *f;
	long sz;
	struct gendisk disk = { .disk_name = "loop0" };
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
	g_img = malloc(sz);
	if (fread(g_img, 1, sz, f) != (size_t)sz)
		return 2;
	fclose(f);
	g_img_bytes = sz;

	g_capacity = g_img_bytes / 512;
	state.limit = 256;
	if (argc > 2)
		g_capacity = (sector_t)strtoull(argv[2], NULL, 0);
	if (argc > 3)
		state.limit = atoi(argv[3]);
	parts = calloc((size_t)state.limit, sizeof(*parts));

	/*
	 * core.c: state->name is copied from disk->disk_name and pp_buf starts
	 * with " %s:" before the parser list runs.
	 */
	snprintf(state.name, sizeof(state.name), "%s", disk.disk_name);
	state.disk = &disk;
	state.parts = parts;
	seq_buf_printf(&state.pp_buf, " %s:", state.name);

	ret = aix_partition(&state);
	printf("ret %d\n", ret);
	printf("ppbuf %s\n", state.pp_buf.buffer);
	for (i = 1; i < state.limit; i++) {
		if (parts[i].size != 0)
			printf("p%d %llu %llu\n", i,
			       (unsigned long long)parts[i].from,
			       (unsigned long long)parts[i].size);
	}
	return 0;
}
