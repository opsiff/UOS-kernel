/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Userspace stand-in for block/partitions/check.h, used only by the
 * differential oracle. It provides exactly what osf.c uses and nothing more;
 * the file under test is osf.c itself, verified byte-identical at test time.
 * The oracle runs on little-endian hosts only, like the kernel builds it
 * compares against.
 */
#ifndef OSF_ORACLE_CHECK_H
#define OSF_ORACLE_CHECK_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint16_t __le16;
typedef uint32_t __le32;
typedef uint8_t u8;
typedef uint64_t sector_t;

/* Identity on the little-endian hosts this oracle targets. */
#define le16_to_cpu(x) ((uint16_t)(x))
#define le32_to_cpu(x) ((uint32_t)(x))

struct parsed_partitions {
	char name[32];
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
}

static inline void seq_buf_puts(struct seq_buf *s, const char *str)
{
	s->len += snprintf(s->buffer + s->len, 64, "%s", str);
}

#endif /* OSF_ORACLE_CHECK_H */
