/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Minimal model of block/partitions/check.h plus the kernel headers aix.c
 * uses. Only the pieces aix.c touches; the semantics are copied from the
 * kernel verbatim so the compiled model behaves like the in-kernel parser
 * (seq_buf_printf truncation included).
 */
#ifndef _CHECK_H
#define _CHECK_H

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>

typedef uint64_t sector_t;
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t u8;

typedef uint16_t __be16;
typedef uint32_t __be32;

#define BDEVNAME_SIZE 32
#define SECTOR_SIZE 512
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define GFP_KERNEL 0
#define __force
#define __always_unused __attribute__((unused))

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

static void __always_unused seq_buf_set_overflow(struct seq_buf *s)
{
	(void)s;
}

/*
 * seq_buf_printf() with the seq_buf_vprintf() truncation semantics of
 * lib/seq_buf.c: vsnprintf writes into the remaining room and the length
 * only advances when the whole formatted text fit.
 */
static int __always_unused seq_buf_printf(struct seq_buf *s, const char *fmt, ...)
{
	va_list args;
	int len;

	va_start(args, fmt);
	if (s->len < sizeof(s->buffer)) {
		len = vsnprintf(s->buffer + s->len, sizeof(s->buffer) - s->len,
				fmt, args);
		if (s->len + len < (int)sizeof(s->buffer))
			s->len += len;
		else
			seq_buf_set_overflow(s);
	} else {
		len = 0;
	}
	va_end(args);
	return len;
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
sector_t get_capacity(const struct gendisk *disk);
void *kmalloc(size_t n, int flags);
void *kzalloc(size_t n, int flags);
void kfree(void *p);
int printk(const char *fmt, ...);

#define kzalloc_objs(type, n) ((type *)kzalloc(sizeof(type) * (n), GFP_KERNEL))

#define pr_warn(fmt, ...) printk(fmt, ##__VA_ARGS__)

static inline void put_dev_sector(Sector p)
{
}

static inline void
put_partition(struct parsed_partitions *p, int n, sector_t from, sector_t size)
{
	if (n < p->limit) {
		p->parts[n].from = from;
		p->parts[n].size = size;
		seq_buf_printf(&p->pp_buf, " %s%d", p->name, n);
	}
}

int aix_partition(struct parsed_partitions *state);

#endif /* _CHECK_H */
