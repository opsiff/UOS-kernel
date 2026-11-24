// SPDX-License-Identifier: GPL-2.0
/*
 * KUnit tests for the LDM (Windows Logical Disk Manager) partition parser.
 *
 * The tests drive the Rust parser through the rust_ldm_parse() entry point
 * of block/partitions/ldm_rust.rs with a synthetic in-memory dynamic disk,
 * so they need no block device.  The layout below mirrors a real LDM
 * database: an MS-DOS label carrying the 0x42 partition type, the primary
 * and backup PRIVHEADs, four TOCBLOCKs, the VMDB and two VBLK sectors.
 *
 * Copyright (c) 2026
 */
#include <kunit/test.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "../../block/partitions/ldm_rust.h"

#define SECTOR_BYTES		512
#define NSECTORS		4096
#define TEST_GUID		"01234567-89ab-cdef-0123-456789abcdef"

/* ldm_parse_privhead()'s diagnostic for a bad PRIVHEAD magic. */
#define LDM_MSG_BAD_PRIVHEAD	"Cannot find PRIVHEAD structure. " \
				"LDM database is corrupt. Aborting."

/* Magic numbers in CPU format (block/partitions/ldm.h). */
#define MAGIC_VMDB		0x564D4442
#define MAGIC_VBLK		0x56424C4B

struct ldm_log_line {
	int level;
	char func[40];
	char msg[256];
};

struct ldm_log_sink {
	int lines;
	struct ldm_log_line line[16];
};

/* One context for both callbacks, like the shim passes state: the read
 * callback uses base/nsectors, the log callback uses the embedded sink.
 */
struct ldm_fake_disk {
	u8 *base;
	u64 nsectors;
	struct ldm_log_sink sink;
};

static void put_be16(u8 *p, u16 v)
{
	p[0] = v >> 8;
	p[1] = v;
}

static void put_be32(u8 *p, u32 v)
{
	put_be16(p, v >> 16);
	put_be16(p + 2, v);
}

static void put_be64(u8 *p, u64 v)
{
	put_be32(p, v >> 32);
	put_be32(p + 4, v);
}

static u8 *sector(struct ldm_fake_disk *d, u64 n)
{
	return d->base + n * SECTOR_BYTES;
}

static bool ldm_test_read(void *ctx, u64 sector_nr, u8 *out)
{
	struct ldm_fake_disk *d = ctx;

	if (sector_nr >= d->nsectors)
		return false;
	memcpy(out, sector(d, sector_nr), SECTOR_BYTES);
	return true;
}

static void ldm_test_log(void *ctx, int level, const char *func,
			 const char *msg)
{
	struct ldm_fake_disk *d = ctx;
	struct ldm_log_sink *sink = &d->sink;
	struct ldm_log_line *l;

	if (sink->lines >= ARRAY_SIZE(sink->line))
		return;
	l = &sink->line[sink->lines++];
	l->level = level;
	strscpy(l->func, func, sizeof(l->func));
	strscpy(l->msg, msg, sizeof(l->msg));
}

static bool has_log(const struct ldm_log_sink *sink, int level,
		    const char *func, const char *substr)
{
	int i;

	for (i = 0; i < sink->lines; i++) {
		if (sink->line[i].level != level)
			continue;
		if (strcmp(sink->line[i].func, func))
			continue;
		if (strstr(sink->line[i].msg, substr))
			return true;
	}
	return false;
}

static void build_mbr(struct ldm_fake_disk *d, bool dynamic)
{
	u8 *s = sector(d, 0);

	memset(s, 0, SECTOR_BYTES);
	if (dynamic)
		s[0x1BE + 4] = 0x42;	/* LDM_PARTITION sys_ind */
	s[0x1FE] = 0x55;
	s[0x1FF] = 0xAA;
}

static void build_privhead(struct ldm_fake_disk *d, u64 n)
{
	u8 *s = sector(d, n);

	memset(s, 0, SECTOR_BYTES);
	memcpy(s, "PRIVHEAD", 8);
	put_be16(s + 0x0C, 2);		/* version 2.11 */
	put_be16(s + 0x0E, 11);
	memcpy(s + 0x30, TEST_GUID, 36);/* disk GUID as an ASCII string */
	put_be64(s + 0x11B, 0);		/* logical_disk_start */
	put_be64(s + 0x123, 2000);	/* logical_disk_size */
	put_be64(s + 0x12B, 2048);	/* config_start */
	put_be64(s + 0x133, 2048);	/* config_size (LDM_DB_SIZE) */
}

static void build_tocblock(struct ldm_fake_disk *d, u64 n, u64 b1_start)
{
	u8 *s = sector(d, n);

	memset(s, 0, SECTOR_BYTES);
	memcpy(s, "TOCBLOCK", 8);
	memcpy(s + 0x24, "config", 6);
	put_be64(s + 0x2E, b1_start);
	put_be64(s + 0x36, 4);
	memcpy(s + 0x46, "log", 3);
	put_be64(s + 0x50, 0);
	put_be64(s + 0x58, 4);
}

static void build_vmdb(struct ldm_fake_disk *d, u64 n)
{
	u8 *s = sector(d, n);

	memset(s, 0, SECTOR_BYTES);
	put_be32(s + 0x00, MAGIC_VMDB);
	put_be32(s + 0x04, 7);		/* last_vblk_seq */
	put_be32(s + 0x08, 256);	/* vblk_size */
	put_be32(s + 0x0C, 512);	/* vblk_offset */
	put_be16(s + 0x10, 1);		/* committed */
	put_be16(s + 0x12, 4);		/* version 4.10 */
	put_be16(s + 0x14, 10);
}

static void build_empty_vblk(struct ldm_fake_disk *d, u64 n, u64 off)
{
	u8 *s = sector(d, n) + off;

	memset(s, 0, 256);
	put_be32(s + 0x00, MAGIC_VBLK);
	/* nrec stays 0: record not in use, ignored by the parser */
}

/*
 * A DSK3 VBLK whose disk GUID matches the privhead GUID, so
 * ldm_get_disk_objid() finds this disk.  The declared length is
 * r_altname + VBLK_SIZE_DSK3 = 49 + 12 = 61.
 */
static void build_dsk3(struct ldm_fake_disk *d, u64 n, u64 off)
{
	u8 *s = sector(d, n) + off;

	memset(s, 0, 256);
	put_be32(s + 0x00, MAGIC_VBLK);
	put_be32(s + 0x08, 1);		/* group */
	put_be16(s + 0x0C, 0);		/* rec */
	put_be16(s + 0x0E, 1);		/* nrec */
	s[0x12] = 0x00;			/* flags */
	s[0x13] = 0x34;			/* DSK3 */
	put_be32(s + 0x14, 61);		/* declared length */
	s[0x18] = 2;			/* obj_id vnum: 0x0102 */
	s[0x19] = 0x01;
	s[0x1A] = 0x02;
	s[0x1B] = 4;			/* name "DISK" */
	memcpy(s + 0x1C, "DISK", 4);
	s[0x20] = 36;			/* disk_id field length */
	memcpy(s + 0x21, TEST_GUID, 36);
	s[0x45] = 3;			/* alt_name "ALT" at 0x18+r_diskid */
	memcpy(s + 0x46, "ALT", 3);
}

/*
 * A PRT3 VBLK owned by the disk (disk_id vnum 0x0102), start sector as
 * given.  The relative offsets are r_objid=3, r_name=8, r_size=11,
 * r_parent=13, r_diskid=16, so the declared length is r_diskid +
 * VBLK_SIZE_PRT3 = 44.
 */
static void build_prt3(struct ldm_fake_disk *d, u64 n, u64 off, u64 start)
{
	u8 *s = sector(d, n) + off;

	memset(s, 0, 256);
	put_be32(s + 0x00, MAGIC_VBLK);
	put_be32(s + 0x08, 2);		/* group */
	put_be16(s + 0x0C, 0);		/* rec */
	put_be16(s + 0x0E, 1);		/* nrec */
	s[0x12] = 0x00;			/* flags */
	s[0x13] = 0x33;			/* PRT3 */
	put_be32(s + 0x14, 44);		/* declared length */
	s[0x18] = 2;			/* obj_id vnum: 0xAABB */
	s[0x19] = 0xAA;
	s[0x1A] = 0xBB;
	s[0x1B] = 4;			/* name "PART" */
	memcpy(s + 0x1C, "PART", 4);
	put_be64(s + 0x2C, start);	/* start at 0x24+r_name (8) */
	put_be64(s + 0x34, 0);		/* volume_offset at 0x2C+r_name */
	s[0x3C] = 2;			/* size vnum at 0x34+r_name: 100 */
	s[0x3D] = 0x00;
	s[0x3E] = 100;
	s[0x3F] = 1;			/* parent_id vnum at 0x34+r_size (11) */
	s[0x40] = 0x00;
	s[0x41] = 2;			/* disk_id vnum at 0x34+r_parent (13) */
	s[0x42] = 0x01;
	s[0x43] = 0x02;
}

static void build_ldm_db(struct ldm_fake_disk *d, bool dynamic,
			 bool corrupt_privhead, bool toc_mismatch,
			 bool with_parts)
{
	memset(d->base, 0, d->nsectors * SECTOR_BYTES);
	build_mbr(d, dynamic);
	build_privhead(d, 6);
	if (corrupt_privhead)
		sector(d, 6)[0] = 'X';
	/* backups are read relative to config_start (2048): 2048+1856=3904
	 * and 2048+2047=4095 (the C loop re-reads ph[0]->config_start).
	 */
	build_privhead(d, 3904);
	/* sector 4095 stays zeroed: the third privhead may fail on
	 * odd-sized disks and ldm.c ignores it (the FIXME path).
	 */
	build_tocblock(d, 2049, 0);
	build_tocblock(d, 2050, 0);
	build_tocblock(d, 4093, toc_mismatch ? 5 : 0);
	build_tocblock(d, 4094, 0);
	build_vmdb(d, 2065);
	build_dsk3(d, 2066, 0);
	build_empty_vblk(d, 2066, 256);
	build_empty_vblk(d, 2067, 0);
	build_empty_vblk(d, 2067, 256);
	if (with_parts) {
		build_prt3(d, 2066, 256, 50);
		build_prt3(d, 2067, 0, 100);
	}
}

static void ldm_valid_database(struct kunit *test)
{
	struct ldm_fake_disk *d;
	struct ldm_rust_part parts[8];
	size_t n = 0;
	int ret;

	/* The fake disk embeds the log sink, which is too large for a
	 * stack frame under -Wframe-larger-than; allocate on the heap
	 * like other KUnit tests do for big buffers.
	 */
	d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, d);
	d->nsectors = NSECTORS;
	d->base = kunit_kzalloc(test, NSECTORS * SECTOR_BYTES, GFP_KERNEL);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, d->base);
	build_ldm_db(d, true, false, false, true);

	ret = rust_ldm_parse(d, ldm_test_read, ldm_test_log, NSECTORS, false,
			     parts, ARRAY_SIZE(parts), &n);

	KUNIT_EXPECT_EQ(test, ret, 1);
	KUNIT_EXPECT_EQ(test, n, 2);
	/* partitions sorted by start sector, part_num 1..2 */
	KUNIT_EXPECT_EQ(test, parts[0].from, 50);
	KUNIT_EXPECT_EQ(test, parts[0].size, 100);
	KUNIT_EXPECT_EQ(test, parts[1].from, 100);
	KUNIT_EXPECT_EQ(test, parts[1].size, 100);
	/* The only diagnostics: the zeroed third privhead fails the magic
	 * check and is reported by ldm_validate_privheads(), two lines in
	 * ldm.c's order (parse line first, validate line second).
	 */
	KUNIT_EXPECT_EQ(test, d->sink.lines, 2);
	KUNIT_EXPECT_TRUE(test,
			  has_log(&d->sink, LDM_RUST_ERR, "ldm_parse_privhead",
				  LDM_MSG_BAD_PRIVHEAD));
	KUNIT_EXPECT_TRUE(test,
			  has_log(&d->sink, LDM_RUST_ERR, "ldm_validate_privheads",
				  "Cannot find PRIVHEAD 3."));
}

static void ldm_plain_disk(struct kunit *test)
{
	struct ldm_fake_disk *d;
	struct ldm_rust_part parts[8];
	size_t n = 0;
	int ret;

	/* The fake disk embeds the log sink, which is too large for a
	 * stack frame under -Wframe-larger-than; allocate on the heap
	 * like other KUnit tests do for big buffers.
	 */
	d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, d);
	d->nsectors = NSECTORS;
	d->base = kunit_kzalloc(test, NSECTORS * SECTOR_BYTES, GFP_KERNEL);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, d->base);
	build_ldm_db(d, false, false, false, false);

	ret = rust_ldm_parse(d, ldm_test_read, ldm_test_log, NSECTORS, false,
			     parts, ARRAY_SIZE(parts), &n);

	KUNIT_EXPECT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, n, 0);
	KUNIT_EXPECT_EQ(test, d->sink.lines, 0);
}

static void ldm_bad_privhead(struct kunit *test)
{
	struct ldm_fake_disk *d;
	struct ldm_rust_part parts[8];
	size_t n = 0;
	int ret;

	/* The fake disk embeds the log sink, which is too large for a
	 * stack frame under -Wframe-larger-than; allocate on the heap
	 * like other KUnit tests do for big buffers.
	 */
	d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, d);
	d->nsectors = NSECTORS;
	d->base = kunit_kzalloc(test, NSECTORS * SECTOR_BYTES, GFP_KERNEL);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, d->base);
	build_ldm_db(d, true, true, false, false);

	ret = rust_ldm_parse(d, ldm_test_read, ldm_test_log, NSECTORS, false,
			     parts, ARRAY_SIZE(parts), &n);

	KUNIT_EXPECT_EQ(test, ret, -1);
	KUNIT_EXPECT_EQ(test, n, 0);
	KUNIT_EXPECT_TRUE(test, has_log(&d->sink, LDM_RUST_ERR,
					"ldm_parse_privhead",
					LDM_MSG_BAD_PRIVHEAD));
	KUNIT_EXPECT_TRUE(test,
			  has_log(&d->sink, LDM_RUST_ERR, "ldm_validate_privheads",
				  "Cannot find PRIVHEAD 1."));
}

static void ldm_toc_mismatch(struct kunit *test)
{
	struct ldm_fake_disk *d;
	struct ldm_rust_part parts[8];
	size_t n = 0;
	int ret;

	/* The fake disk embeds the log sink, which is too large for a
	 * stack frame under -Wframe-larger-than; allocate on the heap
	 * like other KUnit tests do for big buffers.
	 */
	d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, d);
	d->nsectors = NSECTORS;
	d->base = kunit_kzalloc(test, NSECTORS * SECTOR_BYTES, GFP_KERNEL);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, d->base);
	build_ldm_db(d, true, false, true, false);

	ret = rust_ldm_parse(d, ldm_test_read, ldm_test_log, NSECTORS, false,
			     parts, ARRAY_SIZE(parts), &n);

	KUNIT_EXPECT_EQ(test, ret, -1);
	KUNIT_EXPECT_EQ(test, n, 0);
	KUNIT_EXPECT_TRUE(test,
			  has_log(&d->sink, LDM_RUST_CRIT, "ldm_validate_tocblocks",
				  "TOCBLOCKs 0 and 2 do not match."));
}

static void ldm_no_partitions(struct kunit *test)
{
	struct ldm_fake_disk *d;
	struct ldm_rust_part parts[8];
	size_t n = 0;
	int ret;

	/* The fake disk embeds the log sink, which is too large for a
	 * stack frame under -Wframe-larger-than; allocate on the heap
	 * like other KUnit tests do for big buffers.
	 */
	d = kunit_kzalloc(test, sizeof(*d), GFP_KERNEL);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, d);
	d->nsectors = NSECTORS;
	d->base = kunit_kzalloc(test, NSECTORS * SECTOR_BYTES, GFP_KERNEL);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, d->base);
	build_ldm_db(d, true, false, false, false);

	ret = rust_ldm_parse(d, ldm_test_read, ldm_test_log, NSECTORS, false,
			     parts, ARRAY_SIZE(parts), &n);

	/* claimed disk, no data partitions: still a success in ldm.c */
	KUNIT_EXPECT_EQ(test, ret, 1);
	KUNIT_EXPECT_EQ(test, n, 0);
}

static struct kunit_case ldm_test_cases[] = {
	KUNIT_CASE(ldm_valid_database),
	KUNIT_CASE(ldm_plain_disk),
	KUNIT_CASE(ldm_bad_privhead),
	KUNIT_CASE(ldm_toc_mismatch),
	KUNIT_CASE(ldm_no_partitions),
	{}
};

static struct kunit_suite ldm_test_suite = {
	.name = "ldm_partition",
	.test_cases = ldm_test_cases,
};

kunit_test_suite(ldm_test_suite);
