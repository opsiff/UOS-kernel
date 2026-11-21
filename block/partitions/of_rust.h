/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between of_rust_shim.c and the Rust OF parser.
 * Temporary scaffolding: both this header and the shim disappear once the
 * parser owns the partition state (see of_rust.rs).
 */
#ifndef _BLOCK_PARTITIONS_OF_RUST_H
#define _BLOCK_PARTITIONS_OF_RUST_H

#include <linux/of.h>
#include <linux/types.h>

int rust_of_parse(struct device_node *node, int limit, void *ctx,
		  void (*emit)(void *, int, u64, u64, bool, const char *));

#endif /* _BLOCK_PARTITIONS_OF_RUST_H */
