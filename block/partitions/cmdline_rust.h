/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between cmdline_rust_shim.c and the Rust command-line partition
 * parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see cmdline_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_CMDLINE_RUST_H
#define _BLOCK_PARTITIONS_CMDLINE_RUST_H

#include <linux/types.h>

/* Diagnostic kinds replayed by the shim with the exact pr_warn() strings of
 * cmdline.c; keep the numbers identical to KIND_LOG_* in cmdline_rust.rs. */
#define CMDLINE_LOG_SIZE_INVALID	0
#define CMDLINE_LOG_FORMAT_INVALID	1
#define CMDLINE_LOG_NO_BDEV		2
#define CMDLINE_LOG_NO_PARTITION	3

/* Warning kinds replayed by the shim; see KIND_WARN_* in cmdline_rust.rs. */
#define CMDLINE_WARN_HEADER		0
#define CMDLINE_WARN_OVERLAP		1

void *rust_cmdline_parse(const char *cmdline, void *log_ctx,
			 void (*log)(void *, int));
void rust_cmdline_free(void *handle);
int rust_cmdline_emit(void *handle, const char *disk_name, u64 disk_size,
		      int limit, void *ctx,
		      void (*emit)(void *, int, u64, u64, bool, const char *),
		      void (*warn)(void *, int, const char *, u64, u64,
				   const char *, u64, u64));

#endif /* _BLOCK_PARTITIONS_CMDLINE_RUST_H */
