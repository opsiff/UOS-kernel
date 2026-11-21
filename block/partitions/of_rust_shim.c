// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust OF parser.
//
// The parser itself lives in of_rust.rs; this file only adapts the kernel's
// parsed_partitions state to the parser's callback interface. It is
// transitional scaffolding: once the parser owns the state type, this file
// and of.c both go away.
#include <linux/blkdev.h>
#include <linux/of.h>
#include <linux/string.h>

#include "check.h"
#include "of_rust.h"

static void of_rust_emit(void *ctx, int slot, u64 from, u64 size, bool ro,
			 const char *name)
{
	struct parsed_partitions *state = ctx;

	put_partition(state, slot, from, size);
	if (ro)
		state->parts[slot].flags |= ADDPART_FLAG_READONLY;
	/*
	 * of.c copies the label property (or the node name) first and prints
	 * the result. The node name always exists in a real device tree, so
	 * the NULL guard only covers a tree whose property table would make
	 * strscpy() in of.c read past the value anyway; the parser breaks on
	 * slot >= limit before calling us, so parts[slot] is in range.
	 */
	if (name)
		strscpy(state->parts[slot].info.volname, name,
			sizeof(state->parts[slot].info.volname));
	seq_buf_printf(&state->pp_buf, "(%s)", state->parts[slot].info.volname);
}

int of_partition_rust(struct parsed_partitions *state)
{
	struct device *ddev = disk_to_dev(state->disk);
	int ret;

	ret = rust_of_parse(ddev->of_node, state->limit, state, of_rust_emit);
	if (ret != 1)
		return ret;

	/*
	 * Reproduce the pp_buf text of of_partition() exactly: the parser
	 * emits every " sdaN" line through put_partition(), then this
	 * trailing newline. Getting this wrong glues the next printk onto
	 * the partition list.
	 */
	seq_buf_puts(&state->pp_buf, "\n");
	return 1;
}
