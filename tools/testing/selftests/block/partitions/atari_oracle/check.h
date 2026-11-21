/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Userspace stand-in for block/partitions/check.h, used only by the
 * differential oracle. It provides exactly what atari.c uses and nothing
 * more; the file under test is atari.c itself, verified byte-identical at
 * test time. put_partition(), seq_buf_puts() and printk() additionally emit
 * one event line per call, so the oracle output is directly comparable with
 * the Rust harness event stream. The event lines strip the leading/trailing
 * newlines the C strings carry; that normalization is test-only, the kernel
 * shim keeps the exact strings.
 */
#ifndef ATARI_ORACLE_CHECK_H
#define ATARI_ORACLE_CHECK_H

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint32_t __be32;
typedef uint64_t sector_t;
typedef unsigned long ulong;

/* Big endian on the little-endian hosts this oracle targets. */
static inline uint32_t be32_to_cpu(uint32_t x)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	return __builtin_bswap32(x);
#else
	return x;
#endif
}

struct gendisk {
	void *queue;
	uint64_t capacity;
};

struct parsed_partitions {
	char name[32];
	struct gendisk *disk;
	struct part {
		sector_t from;
		sector_t size;
		int flags;
	} *parts;
	int next;
	int limit;
	struct seq_buf {
		char *buffer;
		size_t len;
	} pp_buf;
};

typedef struct {
	void *v;
} Sector;

void *read_part_sector(struct parsed_partitions *state, sector_t n, Sector *p);

static inline void put_dev_sector(Sector p)
{
	free(p.v);
}

static inline uint16_t queue_logical_block_size(void *q)
{
	return 512;
}

static inline uint64_t get_capacity(struct gendisk *d)
{
	return d->capacity;
}

static inline void put_partition(struct parsed_partitions *p, int n,
				 sector_t from, sector_t size)
{
	if (n < p->limit) {
		p->parts[n].from = from;
		p->parts[n].size = size;
		p->pp_buf.len += snprintf(p->pp_buf.buffer + p->pp_buf.len,
					  64, " %s%d", p->name, n);
	}
	printf("part %d %llu %llu\n", n, (unsigned long long)from,
	       (unsigned long long)size);
}

static inline void seq_buf_puts(struct seq_buf *s, const char *str)
{
	size_t i, j;

	s->len += snprintf(s->buffer + s->len, 64, "%s", str);
	/* One event per line: strip the marker's own newlines (only the
	 * trailing "\n" carries one). */
	i = 0;
	while (str[i] == '\n')
		i++;
	j = strlen(str);
	while (j > i && str[j - 1] == '\n')
		j--;
	printf("mark %.*s\n", (int)(j - i), str + i);
}

static int printk(const char *fmt, ...)
{
	va_list ap;
	char buf[256];
	size_t i, j;

	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	/* One event per line: strip the message's own leading/trailing
	 * newlines (atari.c decorates two of the four messages with them). */
	i = 0;
	while (buf[i] == '\n')
		i++;
	j = strlen(buf);
	while (j > i && buf[j - 1] == '\n')
		j--;
	printf("log %.*s\n", (int)(j - i), buf + i);
	return 0;
}

#endif /* ATARI_ORACLE_CHECK_H */
