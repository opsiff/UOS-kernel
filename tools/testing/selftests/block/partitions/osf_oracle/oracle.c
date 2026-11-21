// SPDX-License-Identifier: GPL-2.0
// Differential oracle: drives the real block/partitions/osf.c (copied next
// to this build, byte-identical to the in-tree file) through the same input
// the Rust harness reads and prints the resulting partitions.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"

int osf_partition(struct parsed_partitions *state);

#define IMG_CAP (1u << 20)

static uint8_t img[IMG_CAP];
static size_t img_len;
static char ppbuf[4096];

void *read_part_sector(struct parsed_partitions *state, uint64_t n, Sector *p)
{
	static uint8_t sec[512];

	if (n * 512 + 512 > img_len)
		return NULL;
	memcpy(sec, img + n * 512, 512);
	p->v = (void *)1;
	return sec;
}

static struct part parts[256];

int main(int argc, char **argv)
{
	struct parsed_partitions state;
	FILE *f;
	int ret, i;

	if (argc < 2) {
		fprintf(stderr, "usage: %s <image>\n", argv[0]);
		return 2;
	}
	f = fopen(argv[1], "rb");
	if (!f)
		return 2;
	img_len = fread(img, 1, sizeof(img), f);
	fclose(f);

	memset(&state, 0, sizeof(state));
	strcpy(state.name, "sdX");
	state.parts = parts;
	state.limit = 256;
	state.pp_buf.buffer = ppbuf;

	ret = osf_partition(&state);
	printf("ret %d\n", ret);
	for (i = 1; i < state.limit; i++)
		if (state.parts[i].size)
			printf("p%d %llu %llu\n", i,
			       (unsigned long long)state.parts[i].from,
			       (unsigned long long)state.parts[i].size);
	return 0;
}
