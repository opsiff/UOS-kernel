/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Minimal model of block/partitions/check.h for the differential harness.
 * Only the pieces mac.c touches; the semantics are copied from check.h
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

/* include/linux/genhd.h */
#define DISK_MAX_PARTS 256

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

/* include/linux/log2.h */
static bool __always_unused is_power_of_2(unsigned long n)
{
	return (n != 0 && ((n & (n - 1)) == 0));
}

/* include/linux/kernel.h */
#define round_down(x, y) ((x) & ~((y) - 1))

/* linux/string.h semantics, ASCII-only case folding like the kernel. */
static inline unsigned char model_tolower(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A' + 'a';
	return c;
}

static inline int model_strcasecmp(const char *s1, const char *s2)
{
	unsigned char c1, c2;

	do {
		c1 = model_tolower(*s1++);
		c2 = model_tolower(*s2++);
	} while (c1 == c2 && c1 != '\0');
	return c1 - c2;
}

static inline int model_strncasecmp(const char *s1, const char *s2, size_t len)
{
	unsigned char c1 = 0, c2 = 0;

	if (!len)
		return 0;
	do {
		c1 = *s1++;
		c2 = *s2++;
		if (!c1 || !c2)
			break;
		if (c1 == c2)
			continue;
		c1 = model_tolower(c1);
		c2 = model_tolower(c2);
		if (c1 != c2)
			break;
	} while (--len);
	return (int)c1 - (int)c2;
}

/* Kernel lib/string.c strncmp: stops at the first NUL once both match. */
static inline int model_strncmp(const char *cs, const char *ct, size_t count)
{
	unsigned char c1, c2;

	while (count) {
		c1 = *cs++;
		c2 = *ct++;
		if (c1 != c2)
			return c1 < c2 ? -1 : 1;
		if (!c1)
			break;
		count--;
	}
	return 0;
}

static inline size_t model_strnlen(const char *s, size_t count)
{
	const char *sc;

	for (sc = s; count-- && *sc != '\0'; ++sc)
		/* nothing */;
	return sc - s;
}

#define strcasecmp model_strcasecmp
#define strncasecmp model_strncasecmp
#define strncmp model_strncmp
#define strnlen model_strnlen

struct gendisk {
	char disk_name[BDEVNAME_SIZE];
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

struct partition_meta_info {
	char uuid[128];
	char volname[64];
};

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

int mac_partition(struct parsed_partitions *state);

#endif /* _CHECK_H */
