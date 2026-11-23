// SPDX-License-Identifier: GPL-2.0
//
// Glue between block/partitions/core.c and the Rust Acorn parser.
//
// The parser itself lives in acorn_rust.rs; this file only adapts the
// kernel's sector cache and parsed_partitions state to the parser's callback
// interface, and replays the event stream (header text, partition
// registrations, the "(<name>)" markers) in the exact order acorn.c produces
// it. It is transitional scaffolding: once the parser owns the state type,
// this file and acorn.c both go away.
#include <linux/kconfig.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "check.h"
#include "acorn_rust.h"

#if defined(CONFIG_ACORN_PARTITION_ICS) || defined(CONFIG_ACORN_PARTITION_POWERTEC) || \
	defined(CONFIG_ACORN_PARTITION_EESOX) || defined(CONFIG_ACORN_PARTITION_CUMANA) || \
	defined(CONFIG_ACORN_PARTITION_ADFS)
/*
 * The parser only needs 512-byte sectors, so copy out of the folio instead of
 * handing out a pointer that could outlive the sector.
 */
static bool acorn_rust_read(void *ctx, u64 sector, u8 *out)
{
	struct parsed_partitions *state = ctx;
	Sector sect;
	unsigned char *data;

	data = read_part_sector(state, sector, &sect);
	if (!data)
		return false;
	memcpy(out, data, 512);
	put_dev_sector(sect);
	return true;
}

/*
 * Replay one buffer of events in order. put_partition() reproduces the
 * " nameN" text and the TEXT fragments reproduce the seq_buf_puts() calls of
 * acorn.c, so pp_buf ends byte for byte identical. NAME events reproduce the
 * seq_buf_printf("(%s)") call; the 16 raw name bytes are copied into a local
 * NUL-terminated buffer, which bounds the "%s" replay on images whose
 * on-disk name lacks a terminator (acorn.c over-reads there). The parser
 * flushes full buffers through this same callback, so the replay order is
 * exactly the emission order.
 */
static void acorn_rust_replay(void *ctx, const struct acorn_rust_event *events,
			      size_t n)
{
	struct parsed_partitions *state = ctx;
	size_t i;

	for (i = 0; i < n; i++) {
		const struct acorn_rust_event *e = &events[i];

		switch (e->kind) {
		case ACORN_EV_PART:
			put_partition(state, e->number, e->from, e->size);
			break;
		case ACORN_EV_TEXT: {
			char tmp[17];

			memcpy(tmp, e->text, 16);
			tmp[16] = 0;
			seq_buf_puts(&state->pp_buf, tmp);
			break;
		}
		case ACORN_EV_NAME: {
			char tmp[17];

			memcpy(tmp, e->text, 16);
			tmp[16] = 0;
			seq_buf_printf(&state->pp_buf, "(%s)", tmp);
			break;
		}
		}
	}
}
#endif

#ifdef CONFIG_ACORN_PARTITION_ICS
int adfspart_check_ICS_rust(struct parsed_partitions *state)
{
	struct acorn_rust_event *events;
	size_t n = 0;
	int ret;

	events = kcalloc(ACORN_BUF_EVENTS, sizeof(*events), GFP_KERNEL);
	if (!events)
		/*
		 * Memory pressure: report "not recognised" and let the other
		 * parsers run instead of fabricating the I/O error the C
		 * parser (which allocates nothing here) would never report.
		 */
		return 0;
	ret = rust_adfspart_check_ICS(state, acorn_rust_read, acorn_rust_replay,
				      state->limit, events, ACORN_BUF_EVENTS,
				      &n);
	acorn_rust_replay(state, events, n);
	kfree(events);
	if (ret == -3)
		return 0;
	return ret;
}
#endif

#ifdef CONFIG_ACORN_PARTITION_POWERTEC
int adfspart_check_POWERTEC_rust(struct parsed_partitions *state)
{
	struct acorn_rust_event *events;
	size_t n = 0;
	int ret;

	events = kcalloc(ACORN_BUF_EVENTS, sizeof(*events), GFP_KERNEL);
	if (!events)
		return 0;
	ret = rust_adfspart_check_POWERTEC(state, acorn_rust_read,
					   acorn_rust_replay, events,
					   ACORN_BUF_EVENTS, &n);
	acorn_rust_replay(state, events, n);
	kfree(events);
	if (ret == -3)
		return 0;
	return ret;
}
#endif

#ifdef CONFIG_ACORN_PARTITION_EESOX
int adfspart_check_EESOX_rust(struct parsed_partitions *state)
{
	struct acorn_rust_event *events;
	size_t n = 0;
	int ret;

	events = kcalloc(ACORN_BUF_EVENTS, sizeof(*events), GFP_KERNEL);
	if (!events)
		return 0;
	ret = rust_adfspart_check_EESOX(state, acorn_rust_read,
					acorn_rust_replay,
					get_capacity(state->disk), events,
					ACORN_BUF_EVENTS, &n);
	acorn_rust_replay(state, events, n);
	kfree(events);
	if (ret == -3)
		return 0;
	return ret;
}
#endif

#ifdef CONFIG_ACORN_PARTITION_CUMANA
int adfspart_check_CUMANA_rust(struct parsed_partitions *state)
{
	struct acorn_rust_event *events;
	size_t n = 0;
	int ret;

	events = kcalloc(ACORN_BUF_EVENTS, sizeof(*events), GFP_KERNEL);
	if (!events)
		return 0;
	ret = rust_adfspart_check_CUMANA(state, acorn_rust_read,
					 acorn_rust_replay, state->limit,
					 events, ACORN_BUF_EVENTS, &n);
	acorn_rust_replay(state, events, n);
	kfree(events);
	if (ret == -3)
		return 0;
	return ret;
}
#endif

#ifdef CONFIG_ACORN_PARTITION_ADFS
int adfspart_check_ADFS_rust(struct parsed_partitions *state)
{
	struct acorn_rust_event *events;
	size_t n = 0;
	int ret;

	events = kcalloc(ACORN_BUF_EVENTS, sizeof(*events), GFP_KERNEL);
	if (!events)
		return 0;
	ret = rust_adfspart_check_ADFS(state, acorn_rust_read, acorn_rust_replay,
				       get_capacity(state->disk), state->limit,
				       events, ACORN_BUF_EVENTS, &n);
	acorn_rust_replay(state, events, n);
	kfree(events);
	if (ret == -3)
		return 0;
	return ret;
}
#endif
