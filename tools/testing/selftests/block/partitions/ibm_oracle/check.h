/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Minimal model of block/partitions/check.h plus the kernel headers ibm.c
 * uses. Only the pieces ibm.c touches; the semantics are copied from the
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

typedef uint64_t __u64;
typedef uint32_t __u32;
typedef uint16_t __u16;
typedef uint8_t __u8;
typedef int64_t __s64;
typedef int32_t __s32;
typedef int16_t __s16;
typedef int8_t __s8;

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

#define BDEVNAME_SIZE 32
#define SECTOR_SIZE 512
#define GFP_KERNEL 0
#define __always_unused __attribute__((__unused__))

/* struct hd_geometry, verbatim from include/uapi/linux/hdreg.h. */
struct hd_geometry {
	unsigned char heads;
	unsigned char sectors;
	unsigned short cylinders;
	unsigned long start;
};

struct gendisk;
struct block_device;

struct block_device_operations {
	int (*getgeo)(struct gendisk *, struct hd_geometry *);
};

struct block_device {
	int pad;
};

struct gendisk {
	char disk_name[BDEVNAME_SIZE];
	struct block_device *part0;
	struct block_device_operations *fops;
};

struct partition_meta_info {
	char uuid[128];
	char volname[64];
};

struct seq_buf {
	char buffer[4096];
	size_t len;
};

/* seq_buf_set_overflow() of lib/seq_buf.c: the length becomes the full
 * buffer size and the last byte is forced to NUL, so nothing more can be
 * written and printk() stops there. */
static void __always_unused seq_buf_set_overflow(struct seq_buf *s)
{
	s->len = sizeof(s->buffer);
	if (sizeof(s->buffer) > 0)
		s->buffer[sizeof(s->buffer) - 1] = '\0';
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

/* seq_buf_puts() with the same truncation semantics. */
static int __always_unused seq_buf_puts(struct seq_buf *s, const char *str)
{
	return seq_buf_printf(s, "%s", str);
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
void *kmalloc(size_t n, int flags);
void kfree(void *p);

/*
 * ibm.c runs only on s390, whose native endianness is big-endian, and it
 * memcpy()s on-disk structures into native structs. On this little-endian
 * host the same field reads would see byte-swapped values, so every memcpy
 * of a whole label (88 bytes) or format1 label (140 bytes) is interposed
 * and the multi-byte fields ibm.c dereferences are byte-swapped to emulate
 * the big-endian loads. The 4-byte type and 6-byte name copies are plain
 * char data and stay untouched.
 */
void *oracle_memcpy(void *dst, const void *src, size_t n);
#define memcpy(dst, src, n) oracle_memcpy((dst), (src), (n))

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

/*
 * bdev accessors ibm.c uses; the values are set by the harness driver.
 */
extern unsigned short model_blocksize;
extern sector_t model_nr_sectors;
extern sector_t model_start_sect;

static inline unsigned short
bdev_logical_block_size(const struct block_device *bdev)
{
	(void)bdev;
	return model_blocksize;
}

static inline sector_t bdev_nr_sectors(const struct block_device *bdev)
{
	(void)bdev;
	return model_nr_sectors;
}

static inline sector_t get_start_sect(const struct block_device *bdev)
{
	(void)bdev;
	return model_start_sect;
}

int ibm_partition(struct parsed_partitions *state);

#endif /* _CHECK_H */
