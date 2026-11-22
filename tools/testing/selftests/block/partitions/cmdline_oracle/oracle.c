// SPDX-License-Identifier: GPL-2.0
/*
 * Differential oracle: drives the real block/partitions/cmdline.c (copied
 * next to this build, byte-identical to the in-tree file) through the same
 * case files the Rust harness reads and prints the resulting events.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"

int cmdline_partition(struct parsed_partitions *state);
extern struct obs_kernel_param __setup_tab_cmdline_parts_setup;

static struct part parts[256];
static char ppbuf[4096];

int main(int argc, char **argv)
{
	struct parsed_partitions state;
	struct gendisk disk;
	FILE *f;
	char *line = NULL, *buf = NULL;
	size_t cap = 0, buflen = 0;
	ssize_t n;

	if (argc < 2) {
		fprintf(stderr, "usage: %s <case>\n", argv[0]);
		return 2;
	}
	f = fopen(argv[1], "rb");
	if (!f)
		return 2;

	/* Line 1 is the cmdline string; the registered __setup() handler
	 * captures it exactly like the boot code does. */
	n = getline(&line, &cap, f);
	if (n < 0)
		return 2;
	while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
		line[--n] = 0;
	__setup_tab_cmdline_parts_setup.setup_func(line);

	memset(&state, 0, sizeof(state));
	state.disk = &disk;
	state.parts = parts;
	state.pp_buf.buffer = ppbuf;

	for (;;) {
		char *name, *cstr, *lstr;
		int ret, slot;

		n = getline(&buf, &buflen, f);
		if (n <= 0)
			break;
		while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
			buf[--n] = 0;
		name = strtok(buf, " \t");
		if (!name)
			continue;
		cstr = strtok(NULL, " \t");
		lstr = strtok(NULL, " \t");
		if (!cstr || !lstr)
			continue;

		/* Mirror core.c check_partition(): fresh parts, the pp_buf
		 * prefix " %s:" and the p trick on the state name. */
		memset(parts, 0, sizeof(parts));
		memset(&disk, 0, sizeof(disk));
		disk.capacity = strtoull(cstr, NULL, 10);
		state.limit = atoi(lstr);
		if (state.limit > 256)
			state.limit = 256;
		if (state.limit < 1)
			state.limit = 1;
		strcpy(state.name, name);
		strcpy(disk.disk_name, name);
		seq_buf_init(&state.pp_buf, ppbuf, sizeof(ppbuf));
		seq_buf_printf(&state.pp_buf, " %s:", state.name);
		{
			size_t l = strlen(state.name);
			if (l && isdigit((unsigned char)state.name[l - 1]))
				sprintf(state.name, "p");
		}

		ret = cmdline_partition(&state);
		printf("ret %d\n", ret);
		printf("pp %s\n", ppbuf);
		for (slot = 1; slot < state.limit; slot++) {
			struct part *p = &state.parts[slot];

			if (!p->from && !p->size && !p->flags && !p->has_info &&
			    !p->info.volname[0])
				continue;
			printf("E %d %llu %llu %d %d %s\n", slot,
			       (unsigned long long)p->from,
			       (unsigned long long)p->size, p->flags,
			       p->has_info ? 1 : 0, p->info.volname);
		}
	}
	fclose(f);
	return 0;
}
