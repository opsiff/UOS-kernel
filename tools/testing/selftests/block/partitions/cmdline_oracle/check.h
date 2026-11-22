/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Userspace stand-in for block/partitions/check.h, used only by the
 * differential oracle. It provides exactly what cmdline.c uses and nothing
 * more; the file under test is cmdline.c itself, verified byte-identical at
 * test time. put_partition(), the seq_buf helpers, pr_warn() and the slab
 * helpers emit the same event format as the Rust harness, so the two outputs
 * are directly comparable.
 */
#ifndef CMDLINE_ORACLE_CHECK_H
#define CMDLINE_ORACLE_CHECK_H

#include <ctype.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint64_t sector_t;
typedef uint64_t u64;
typedef int gfp_t;

#define BDEVNAME_SIZE 32
#define ADDPART_FLAG_READONLY 4
#define PAGE_SIZE 4096
#define GFP_KERNEL 0
#define ENOMEM 12
#define EINVAL 22
#define __init __attribute__((__unused__))

struct gendisk {
	uint64_t capacity;
	char disk_name[BDEVNAME_SIZE];
};

struct partition_meta_info {
	char volname[64];
};

struct parsed_partitions {
	struct gendisk *disk;
	char name[BDEVNAME_SIZE];
	struct part {
		sector_t from;
		sector_t size;
		int flags;
		bool has_info;
		struct partition_meta_info info;
	} *parts;
	int next;
	int limit;
	struct seq_buf {
		char *buffer;
		size_t len;
	} pp_buf;
};

/* Kernel helpers with the exact kernel semantics (see oracle-lib.c). */
unsigned long long memparse(const char *ptr, char **retptr);
char *strsep(char **s, const char *ct);
ssize_t strscpy(char *dest, const char *src, size_t count);

void *kzalloc(size_t size);
void kfree(void *p);
#define kzalloc_obj(type)	kzalloc(sizeof(type))
char *kstrdup(const char *s, gfp_t gfp);

void seq_buf_printf(struct seq_buf *b, const char *fmt, ...);
void seq_buf_puts(struct seq_buf *b, const char *s);
#define seq_buf_init(b, buf, size)	do { (b)->buffer = (buf); (b)->len = 0; } while (0)
#define seq_buf_str(b)			((b)->buffer)

/* pr_warn() prints one "warn <text>" event line, the format the Rust harness
 * uses for the same diagnostic replay. */
#define pr_warn(fmt, ...)	oracle_pr_warn(fmt, ##__VA_ARGS__)
void oracle_pr_warn(const char *fmt, ...);

static inline uint64_t get_capacity(struct gendisk *disk)
{
	return disk->capacity;
}

static inline void put_partition(struct parsed_partitions *p, int n,
				 sector_t from, sector_t size)
{
	if (n < p->limit) {
		p->parts[n].from = from;
		p->parts[n].size = size;
		seq_buf_printf(&p->pp_buf, " %s%d", p->name, n);
	}
}

/* __setup() stand-in: registers the handler where oracle.c can call it the
 * way init/main.c would after parsing blkdevparts=. */
struct obs_kernel_param {
	const char *str;
	int (*setup_func)(char *);
	int early;
};
#define __setup(str, fn) 	struct obs_kernel_param __setup_tab_##fn = { str, fn, 0 }

#endif /* CMDLINE_ORACLE_CHECK_H */
