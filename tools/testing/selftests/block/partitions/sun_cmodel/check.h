/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Minimal model of block/partitions/check.h for the differential harness.
 * Only the pieces sun.c touches; the semantics are copied from check.h
 * verbatim so the compiled model behaves like the in-kernel parser.
 */
#ifndef _CHECK_H
#define _CHECK_H

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

typedef uint64_t sector_t;
typedef uint16_t __be16;
typedef uint32_t __be32;
typedef uint8_t u8;

#define BDEVNAME_SIZE 32

#define __always_unused __attribute__((unused))

/* block/blk.h:653-655 */
#define ADDPART_FLAG_NONE 0
#define ADDPART_FLAG_RAID 1
#define ADDPART_FLAG_WHOLEDISK 2
#define ADDPART_FLAG_READONLY 4

static __be16 __always_unused be16_to_cpu(__be16 x)
{
	return __builtin_bswap16(x);
}

static __be32 __always_unused be32_to_cpu(__be32 x)
{
	return __builtin_bswap32(x);
}

struct gendisk {
	char disk_name[BDEVNAME_SIZE];
};

struct partition_meta_info {
	char uuid[128];
	char volname[64];
};

struct seq_buf {
	char buffer[4096];
	size_t len;
};

static void __always_unused seq_buf_puts(struct seq_buf *s, const char *str)
{
	strncpy(s->buffer + s->len, str, sizeof(s->buffer) - s->len - 1);
	s->len += strlen(str);
}

struct model_part {
	sector_t from;
	sector_t size;
	int flags;
	bool has_info;
	struct partition_meta_info info;
};

struct parsed_partitions {
	struct gendisk *disk;
	char name[BDEVNAME_SIZE];
	struct model_part *parts;
	int next;
	int limit;
	bool access_beyond_eod;
	struct seq_buf pp_buf;
};

struct folio {
	int unused;
};

typedef struct {
	struct folio *v;
} Sector;

void *read_part_sector(struct parsed_partitions *state, sector_t n, Sector *p);

static inline void put_dev_sector(Sector p)
{
}

static inline void
put_partition(struct parsed_partitions *p, int n, sector_t from, sector_t size)
{
	if (n < p->limit) {
		p->parts[n].from = from;
		p->parts[n].size = size;
		snprintf(p->pp_buf.buffer + p->pp_buf.len,
			 sizeof(p->pp_buf.buffer) - p->pp_buf.len,
			 " %s%d", p->name, n);
		p->pp_buf.len = strlen(p->pp_buf.buffer);
	}
}

int sun_partition(struct parsed_partitions *state);
int printk(const char *fmt, ...);

#endif /* _CHECK_H */
