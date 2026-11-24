/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Model of block/partitions/efi.h for the userspace oracle: the structs
 * and constants are copied verbatim, the includes are replaced by plain
 * types, and efi_guidcmp()/efi_guid_to_str() model the kernel versions
 * (memcmp and sprintf("%pUl"), whose byte order is guid_index of
 * lib/uuid.c).
 */
#ifndef _MODEL_EFI_H
#define _MODEL_EFI_H

#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;

typedef uint64_t __le64;
typedef uint32_t __le32;
typedef uint16_t __le16;

#define le64_to_cpu(x) ((u64)(x))
#define le32_to_cpu(x) ((u32)(x))
#define le16_to_cpu(x) ((u16)(x))
#define cpu_to_le32(x) ((__le32)(x))

#define MSDOS_MBR_SIGNATURE 0xaa55
#define EFI_PMBR_OSTYPE_EFI 0xEF
#define EFI_PMBR_OSTYPE_EFI_GPT 0xEE

#define GPT_MBR_PROTECTIVE  1
#define GPT_MBR_HYBRID      2

#define GPT_HEADER_SIGNATURE 0x5452415020494645ULL
#define GPT_HEADER_REVISION_V1 0x00010000
#define GPT_PRIMARY_PARTITION_TABLE_LBA 1

#define PARTITION_SYSTEM_GUID \
	EFI_GUID(0xC12A7328, 0xF81F, 0x11d2, \
		 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B)
#define LEGACY_MBR_PARTITION_GUID \
	EFI_GUID(0x024DEE41, 0x33E7, 0x11d3, \
		 0x9D, 0x69, 0x00, 0x08, 0xC7, 0x81, 0xF3, 0x9F)
#define PARTITION_MSFT_RESERVED_GUID \
	EFI_GUID(0xE3C9E316, 0x0B5C, 0x4DB8, \
		 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE)
#define PARTITION_BASIC_DATA_GUID \
	EFI_GUID(0xEBD0A0A2, 0xB9E5, 0x4433, \
		 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7)
#define PARTITION_LINUX_RAID_GUID \
	EFI_GUID(0xa19d880f, 0x05fc, 0x4d3b, \
		 0xa0, 0x06, 0x74, 0x3f, 0x0f, 0x84, 0x91, 0x1e)
#define PARTITION_LINUX_SWAP_GUID \
	EFI_GUID(0x0657fd6d, 0xa4ab, 0x43c4, \
		 0x84, 0xe5, 0x09, 0x33, 0xc8, 0x4b, 0x4f, 0x4f)
#define PARTITION_LINUX_LVM_GUID \
	EFI_GUID(0xe6d6d379, 0xf507, 0x44c2, \
		 0xa2, 0x3c, 0x23, 0x8f, 0x2a, 0x3d, 0xf9, 0x28)

#define NULL_GUID \
	EFI_GUID(0x00000000, 0x0000, 0x0000, \
		 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)

typedef struct {
	u8 b[16];
} efi_guid_t;

#define EFI_GUID(a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
((efi_guid_t) \
{{ (a) & 0xff, ((a) >> 8) & 0xff, ((a) >> 16) & 0xff, ((a) >> 24) & 0xff, \
	  (b) & 0xff, ((b) >> 8) & 0xff, \
	  (c) & 0xff, ((c) >> 8) & 0xff, \
	  (d0), (d1), (d2), (d3), (d4), (d5), (d6), (d7) }})

static inline int efi_guidcmp(efi_guid_t left, efi_guid_t right)
{
	return memcmp(&left, &right, sizeof(efi_guid_t));
}

/* sprintf("%pUl") with the guid_index byte order of lib/uuid.c. */
static inline char *efi_guid_to_str(const efi_guid_t *guid, char *out)
{
	static const u8 idx[16] = {3, 2, 1, 0, 5, 4, 7, 6,
				   8, 9, 10, 11, 12, 13, 14, 15};
	static const char hex[] = "0123456789abcdef";
	int i, o = 0;

	for (i = 0; i < 16; i++) {
		out[o++] = hex[guid->b[idx[i]] >> 4];
		out[o++] = hex[guid->b[idx[i]] & 0x0f];
		if (i == 3 || i == 5 || i == 7 || i == 9)
			out[o++] = '-';
	}
	out[o] = 0;
	return out;
}

typedef struct _gpt_header {
	__le64 signature;
	__le32 revision;
	__le32 header_size;
	__le32 header_crc32;
	__le32 reserved1;
	__le64 my_lba;
	__le64 alternate_lba;
	__le64 first_usable_lba;
	__le64 last_usable_lba;
	efi_guid_t disk_guid;
	__le64 partition_entry_lba;
	__le32 num_partition_entries;
	__le32 sizeof_partition_entry;
	__le32 partition_entry_array_crc32;
} __attribute__((packed)) gpt_header;

typedef struct _gpt_entry {
	efi_guid_t partition_type_guid;
	efi_guid_t unique_partition_guid;
	__le64 starting_lba;
	__le64 ending_lba;
	__le64 attributes;
	__le16 partition_name[72/sizeof(__le16)];
} __attribute__((packed)) gpt_entry;

typedef struct _gpt_mbr_record {
	u8	boot_indicator;
	u8	start_head;
	u8	start_sector;
	u8	start_track;
	u8	os_type;
	u8	end_head;
	u8	end_sector;
	u8	end_track;
	__le32	starting_lba;
	__le32	size_in_lba;
} __attribute__((packed)) gpt_mbr_record;

typedef struct _legacy_mbr {
	u8 boot_code[440];
	__le32 unique_mbr_signature;
	__le16 unknown;
	gpt_mbr_record partition_record[4];
	__le16 signature;
} __attribute__((packed)) legacy_mbr;

#endif
