/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Minimal model of block/partitions/check.h plus the block device pieces
 * efi.c touches. The semantics are copied from the kernel verbatim so the
 * compiled model behaves like the in-kernel parser, seq_buf truncation
 * included. The bdev accessors read the model globals the oracle driver
 * sets.
 */
#ifndef _MODEL_CHECK_H
#define _MODEL_CHECK_H

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <linux/kernel.h>

typedef uint64_t sector_t;
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t u8;

#define BDEVNAME_SIZE 32
#define SECTOR_SIZE 512
#define PAGE_SIZE 4096

#define ADDPART_FLAG_RAID 1

struct partition_meta_info {
	char uuid[37];
	u8 volname[64];
};

struct block_device;
struct gendisk;

struct block_device_operations {
	int (*alternative_gpt_sector)(struct gendisk *disk, sector_t *sector);
};

struct block_device {
	int pad;
};

struct request_queue {
	int pad;
};

struct gendisk {
	char disk_name[BDEVNAME_SIZE];
	struct block_device *part0;
	struct block_device_operations *fops;
	struct request_queue *queue;
};

struct seq_buf {
	char buffer[PAGE_SIZE];
	size_t len;
};

static void seq_buf_set_overflow(struct seq_buf *s)
{
	s->len = sizeof(s->buffer);
	if (sizeof(s->buffer) > 0)
		s->buffer[sizeof(s->buffer) - 1] = '\0';
}

/* seq_buf_printf() with the seq_buf_vprintf() truncation semantics of
 * lib/seq_buf.c.
 */
static int seq_buf_printf(struct seq_buf *s, const char *fmt, ...)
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

static int seq_buf_puts(struct seq_buf *s, const char *str)
{
	return seq_buf_printf(s, "%s", str);
}

struct parsed_partitions {
	struct gendisk *disk;
	char name[BDEVNAME_SIZE];
	struct {
		sector_t from;
		sector_t size;
		int flags;
		bool has_info;
		struct partition_meta_info info;
	} *parts;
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
	(void)p;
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

/* Model globals the oracle driver sets before running the parser. */
extern unsigned char *g_img;
extern size_t g_img_bytes;
extern sector_t model_capacity;
extern unsigned int model_ssz;
extern sector_t model_alt_sector;
extern int model_alt_rc;

static inline unsigned int
queue_logical_block_size(const struct request_queue *q)
{
	(void)q;
	return model_ssz;
}

static inline sector_t bdev_nr_bytes(const struct block_device *bdev)
{
	(void)bdev;
	return model_capacity * SECTOR_SIZE;
}

static inline sector_t get_capacity(const struct gendisk *disk)
{
	(void)disk;
	return model_capacity;
}

int efi_partition(struct parsed_partitions *state);

#endif
