// SPDX-License-Identifier: GPL-2.0
/*
 * Differential model driver: runs the real mac.c against an image file and
 * prints the same normalised shape the Rust harness prints.
 */
#include "check.h"

static unsigned char *g_img;
static size_t g_img_bytes;

void *read_part_sector(struct parsed_partitions *state, sector_t n, Sector *p)
{
	size_t off = (size_t)n * 512;

	if (off + 512 > g_img_bytes)
		return NULL;
	p->v = (struct folio *)1;
	return g_img + off;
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

	ret = mac_partition(&state);
	printf("ret %d\n", ret);
	printf("ppbuf %s\n", state.pp_buf.buffer);
	/* mac.c emits an entry for every slot it owns, even a zero-length one,
	 * so an untouched slot is only told apart by all three fields being
	 * zero; the diff script uses the same filter on the Rust side. */
	for (i = 1; i < 256; i++) {
		if (parts[i].from != 0 || parts[i].size != 0 || parts[i].flags != 0)
			printf("p%d %llu %llu %d\n", i,
			       (unsigned long long)parts[i].from,
			       (unsigned long long)parts[i].size,
			       parts[i].flags);
	}
	return 0;
}
