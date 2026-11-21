/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Userspace copy of block/partitions/atari.h, used only by the differential
 * oracle. The layout is byte-identical to the in-tree header, enforced by
 * the size and offset assertions below.
 */
#ifndef ATARI_ORACLE_ATARI_H
#define ATARI_ORACLE_ATARI_H

#include <stdint.h>

struct partition_info {
	uint8_t flg;		/* bit 0: active; bit 7: bootable */
	char id[3];		/* "GEM", "BGM", "XGM", or other */
	uint32_t st;		/* start of partition (big endian) */
	uint32_t siz;		/* length of partition (big endian) */
};

struct rootsector {
	char unused[0x156];	/* room for boot code */
	struct partition_info icdpart[8]; /* ICD partitions 5..12 */
	char unused2[0xc];
	uint32_t hd_siz;	/* size of disk in blocks */
	struct partition_info part[4];
	uint32_t bsl_st;	/* start of bad sector list */
	uint32_t bsl_cnt;	/* length of bad sector list */
	uint16_t checksum;	/* checksum for bootable disks */
} __attribute__((packed));

_Static_assert(sizeof(struct rootsector) == 512, "rootsector layout");
_Static_assert(sizeof(struct partition_info) == 12, "partition_info layout");
_Static_assert(__builtin_offsetof(struct rootsector, icdpart) == 0x156,
	       "icdpart offset");
_Static_assert(__builtin_offsetof(struct rootsector, part) == 454,
	       "part offset");

#endif /* ATARI_ORACLE_ATARI_H */
