// SPDX-License-Identifier: GPL-2.0
// Differential oracle: drives the real block/partitions/atari.c (copied next
// to this build, byte-identical to the in-tree file) through the same input
// the Rust harness reads and prints the resulting events.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"

int atari_partition(struct parsed_partitions *state);

static uint8_t *img;
static size_t img_len;
static char ppbuf[4096];

void *read_part_sector(struct parsed_partitions *state, uint64_t n, Sector *p)
{
	uint8_t *sec;

	/* The kernel bounds reads by get_capacity(), so the oracle does too;
	 * the image-length bound only guards the userspace buffer. */
	if (n >= state->disk->capacity || n * 512 + 512 > img_len) {
		p->v = NULL;
		return NULL;
	}
	/* One buffer per read, like the folio the kernel hands out: atari.c
	 * keeps rs (sector 0) alive across the extended-chain reads, and a
	 * shared static buffer would alias it. put_dev_sector() frees the
	 * copy at the exact point atari.c releases the folio. */
	sec = malloc(512);
	if (!sec)
		return NULL;
	memcpy(sec, img + n * 512, 512);
	p->v = sec;
	return sec;
}

static struct part parts[256];

int main(int argc, char **argv)
{
	struct parsed_partitions state;
	struct gendisk disk;
	FILE *f;
	int ret;

	if (argc < 2) {
		fprintf(stderr, "usage: %s <image> [capacity] [limit]\n", argv[0]);
		return 2;
	}
	f = fopen(argv[1], "rb");
	if (!f)
		return 2;
	fseek(f, 0, SEEK_END);
	img_len = (size_t)ftell(f);
	fseek(f, 0, SEEK_SET);
	img = malloc(img_len ? img_len : 1);
	if (!img)
		return 2;
	if (fread(img, 1, img_len, f) != img_len)
		return 2;
	fclose(f);

	memset(&state, 0, sizeof(state));
	strcpy(state.name, "sdX");
	state.disk = &disk;
	memset(&disk, 0, sizeof(disk));
	disk.queue = (void *)1;
	disk.capacity = (argc > 2 && argv[2][0]) ?
		strtoull(argv[2], NULL, 10) : (uint64_t)(img_len / 512);
	state.parts = parts;
	state.limit = (argc > 3 && argv[3][0]) ? atoi(argv[3]) : 256;
	state.pp_buf.buffer = ppbuf;

	ret = atari_partition(&state);
	printf("ret %d\n", ret);
	return 0;
}
