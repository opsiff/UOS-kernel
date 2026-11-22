// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust command-line partition
// parser.
//
// The parser itself lives in cmdline_rust.rs; this file only holds the boot
// command line captured by __setup(), replays the parser's partition events,
// warnings and diagnostics into the kernel state, and keeps the opaque
// handle. It is transitional scaffolding: once the parser owns the state
// type, this file and cmdline.c both go away.
#include <linux/blkdev.h>
#include <linux/init.h>
#include <linux/string.h>

#include "check.h"
#include "cmdline_rust.h"

/*
 * Boot command line captured by __setup(); NULL until blkdevparts= is seen
 * and again after the first parse. bdev_parts is the opaque Rust handle.
 * Both mirror the static globals of cmdline.c:225-226.
 */
static char *cmdline;
static void *bdev_parts;

static int __init cmdline_parts_setup(char *s)
{
	cmdline = s;
	return 1;
}
__setup("blkdevparts=", cmdline_parts_setup);

/* Replay the diagnostic pr_warn() calls of cmdline.c. The strings are byte
 * for byte the ones parse_subpart()/parse_parts()/cmdline_parts_parse()
 * print; the parser reports which one fired through the kind. */
static void cmdline_rust_log(void *ctx, int kind)
{
	switch (kind) {
	case CMDLINE_LOG_SIZE_INVALID:
		pr_warn("cmdline partition size is invalid.");
		break;
	case CMDLINE_LOG_FORMAT_INVALID:
		pr_warn("cmdline partition format is invalid.");
		break;
	case CMDLINE_LOG_NO_BDEV:
		pr_warn("cmdline partition has no block device.");
		break;
	case CMDLINE_LOG_NO_PARTITION:
		pr_warn("cmdline partition has no valid partition.");
		break;
	}
}

/* Replay one add_part() (cmdline.c:228-250) event. The parser already
 * stopped at slot >= limit, so the put_partition() guard is defensive. */
static void cmdline_rust_emit(void *ctx, int slot, u64 from, u64 size, bool ro,
			      const char *name)
{
	struct parsed_partitions *state = ctx;

	put_partition(state, slot, from, size);
	if (ro)
		state->parts[slot].flags |= ADDPART_FLAG_READONLY;
	strscpy(state->parts[slot].info.volname, name,
		sizeof(state->parts[slot].info.volname));
	seq_buf_printf(&state->pp_buf, "(%s)", state->parts[slot].info.volname);
	state->parts[slot].has_info = true;
}

/* Replay the overlap warnings of cmdline_parts_verifier() (cmdline.c:316).
 * The parser emits the header once before the first overlap, then one call
 * per pair with the exact byte offsets cmdline.c prints. */
static void cmdline_rust_warn(void *ctx, int kind, const char *name1, u64 from1,
			      u64 size1, const char *name2, u64 from2,
			      u64 size2)
{
	switch (kind) {
	case CMDLINE_WARN_HEADER:
		pr_warn("Overlapping partitions are used in command line partitions.");
		pr_warn("Don't use filesystems on overlapping partitions:");
		break;
	case CMDLINE_WARN_OVERLAP:
		pr_warn("%s[%llu,%llu] overlaps with %s[%llu,%llu].",
			name1, from1, size1, name2, from2, size2);
		break;
	}
}

int cmdline_partition_rust(struct parsed_partitions *state)
{
	int ret;

	/* cmdline.c:357-365: parse on the first call, drop the old table
	 * first exactly like cmdline.c, and clear cmdline either way. */
	if (cmdline) {
		if (bdev_parts)
			rust_cmdline_free(bdev_parts);
		bdev_parts = rust_cmdline_parse(cmdline, NULL, cmdline_rust_log);
		cmdline = NULL;
		if (!bdev_parts)
			return -1;
	}

	if (!bdev_parts)
		return 0;

	ret = rust_cmdline_emit(bdev_parts, state->disk->disk_name,
				get_capacity(state->disk) << 9, state->limit,
				state, cmdline_rust_emit, cmdline_rust_warn);
	if (ret != 1)
		return ret;

	/* cmdline.c:380: close the partition log line. */
	seq_buf_puts(&state->pp_buf, "\n");
	return 1;
}
