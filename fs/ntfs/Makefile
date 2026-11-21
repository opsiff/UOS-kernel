# SPDX-License-Identifier: GPL-2.0

obj-$(CONFIG_NTFS_FS) += ntfs.o

ntfs-y := aops.o attrib.o collate.o dir.o file.o index.o inode.o \
	  mft.o mst.o namei.o runlist.o super.o unistr.o attrlist.o ea.o \
	  upcase.o bitmap.o lcnalloc.o logfile.o reparse.o compress.o \
	  iomap.o debug.o sysctl.o object_id.o bdev-io.o named_stream.o

ntfs-$(CONFIG_NTFS_FS_WOF_COMPRESSION) += wof.o \
	lib/decompress_common.o lib/lzx_decompress.o lib/xpress_decompress.o

# fs/ntfs/sysctl_rust.rs is the CONFIG_RUST=y half of the unit;
# fs/ntfs/sysctl.c then builds to an empty object. The Rust source is named
# sysctl_rust.rs so kbuild picks the Rust rule for sysctl_rust.o instead of
# the C rule for a sysctl.o that has both a .c and a .rs source next to it.
ntfs-$(CONFIG_RUST) += sysctl_rust.o

ccflags-$(CONFIG_NTFS_DEBUG) += -DDEBUG
