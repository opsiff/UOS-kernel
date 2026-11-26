/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SW842_H__
#define __SW842_H__

#define SW842_MEM_COMPRESS	(0xf000)

int sw842_compress(const u8 *src, unsigned int srclen,
		   u8 *dst, unsigned int *destlen, void *wmem);

#ifdef CONFIG_RUST
/*
 * With CONFIG_RUST=y the implementation lives in
 * rust/kernel/sw842_compress.rs and lib/842/842_compress.c forwards to
 * this transitional symbol.  With CONFIG_RUST=n the C implementation in
 * the file's #else branch is used instead (include/linux/timerqueue.h
 * does the same).
 */
int sw842_compress_rs(const u8 *src, unsigned int srclen,
		      u8 *dst, unsigned int *destlen, void *wmem, bool strict);
#endif

int sw842_decompress(const u8 *src, unsigned int srclen,
		     u8 *dst, unsigned int *destlen);
#ifdef CONFIG_RUST
/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/sw842.rs and lib/842/842_decompress.c forwards through this
 * symbol. Remove together with the forwarder and the
 * transition-symbols.md entry.
 */
int sw842_decompress_rs(const u8 *src, unsigned int srclen,
			u8 *dst, unsigned int *destlen);
#endif /* CONFIG_RUST */

#endif
