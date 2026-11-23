/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Event stream between efi_rust.rs and efi_rust_shim.c.
 *
 * The layout mirrors the Entry struct of efi_rust.rs one field for one;
 * the _Static_asserts below pin it at compile time in the kernel build.
 * Rust-capable targets are 64-bit with 8-byte u64 alignment, so the
 * absolute offsets hold on every configuration that can build efi_rust.o.
 */
#ifndef _BLK_EFI_RUST_H
#define _BLK_EFI_RUST_H

#include <linux/stddef.h>
#include <linux/types.h>
#include <linux/blkdev.h>

struct efi_rust_part {
	u32 number;
	u64 from;
	u64 size;
	int flags;
	u8 uuid[PARTITION_META_INFO_UUIDLTH];
	u8 volname[PARTITION_META_INFO_VOLNAMELTH];
	u8 has_info;
};

/* Target-independent: the metadata arrays keep the kernel sizes, and
 * has_info follows volname with no padding between them. */
_Static_assert(sizeof(((struct efi_rust_part *)0)->uuid) ==
	       PARTITION_META_INFO_UUIDLTH,
	       "efi_rust_part uuid size must match partition_meta_info");
_Static_assert(sizeof(((struct efi_rust_part *)0)->volname) ==
	       PARTITION_META_INFO_VOLNAMELTH,
	       "efi_rust_part volname size must match partition_meta_info");
_Static_assert(offsetof(struct efi_rust_part, has_info) ==
	       offsetof(struct efi_rust_part, volname) +
		       PARTITION_META_INFO_VOLNAMELTH,
	       "efi_rust_part has_info must follow volname");

/* The layout pin from the smoke trail (size 136, offsets 0/8/16/24/28/65/129). */
#ifdef CONFIG_64BIT
_Static_assert(sizeof(struct efi_rust_part) == 136,
	       "efi_rust_part layout must match Entry in efi_rust.rs");
_Static_assert(offsetof(struct efi_rust_part, number) == 0,
	       "efi_rust_part number offset must match Entry in efi_rust.rs");
_Static_assert(offsetof(struct efi_rust_part, from) == 8,
	       "efi_rust_part from offset must match Entry in efi_rust.rs");
_Static_assert(offsetof(struct efi_rust_part, size) == 16,
	       "efi_rust_part size offset must match Entry in efi_rust.rs");
_Static_assert(offsetof(struct efi_rust_part, flags) == 24,
	       "efi_rust_part flags offset must match Entry in efi_rust.rs");
_Static_assert(offsetof(struct efi_rust_part, uuid) == 28,
	       "efi_rust_part uuid offset must match Entry in efi_rust.rs");
_Static_assert(offsetof(struct efi_rust_part, volname) == 65,
	       "efi_rust_part volname offset must match Entry in efi_rust.rs");
_Static_assert(offsetof(struct efi_rust_part, has_info) == 129,
	       "efi_rust_part has_info offset must match Entry in efi_rust.rs");
#endif

int rust_efi_parse(void *ctx,
		   bool (*read)(void *ctx, u64 sector, u8 *out),
		   void *(*alloc)(void *ctx, size_t size),
		   void (*free)(void *ctx, void *p),
		   void (*warn)(void *ctx, u32 code, u64 a, u64 b),
		   int (*alt_sector)(void *disk, u64 *sector),
		   void *disk,
		   bool force_gpt,
		   u64 scale,
		   unsigned int ssz,
		   u64 total_sectors,
		   u64 last_lba,
		   u64 kmalloc_max,
		   int limit,
		   struct efi_rust_part *out,
		   int cap,
		   size_t *out_len);

#endif
