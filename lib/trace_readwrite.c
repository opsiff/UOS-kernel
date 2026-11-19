// SPDX-License-Identifier: GPL-2.0-only
/*
 * Register read and write tracepoints
 *
 * Copyright (c) 2021-2022 Qualcomm Innovation Center, Inc. All rights reserved.
 */

#include <linux/ftrace.h>
#include <linux/module.h>
#include <linux/io.h>

#define CREATE_TRACE_POINTS
#ifdef CONFIG_RUST
#define CREATE_RUST_TRACE_POINTS
#endif
#include <trace/events/rwmmio.h>

#ifdef CONFIG_TRACE_MMIO_ACCESS

#ifdef CONFIG_RUST
/*
 * With CONFIG_RUST=y the four log functions live in
 * rust/kernel/trace_readwrite.rs; this file keeps the C ABI, the
 * EXPORT_SYMBOL_GPL()s and the tracepoint definitions.  With CONFIG_RUST=n
 * the original C implementation below is used instead, so a kernel without
 * Rust support still links.
 */
void log_write_mmio_rs(u64 val, u8 width, volatile void __iomem *addr,
		       unsigned long caller_addr, unsigned long caller_addr0);
void log_post_write_mmio_rs(u64 val, u8 width, volatile void __iomem *addr,
			    unsigned long caller_addr,
			    unsigned long caller_addr0);
void log_read_mmio_rs(u8 width, const volatile void __iomem *addr,
		      unsigned long caller_addr, unsigned long caller_addr0);
void log_post_read_mmio_rs(u64 val, u8 width, const volatile void __iomem *addr,
			   unsigned long caller_addr,
			   unsigned long caller_addr0);

void log_write_mmio(u64 val, u8 width, volatile void __iomem *addr,
		    unsigned long caller_addr, unsigned long caller_addr0)
{
	log_write_mmio_rs(val, width, addr, caller_addr, caller_addr0);
}
EXPORT_SYMBOL_GPL(log_write_mmio);

void log_post_write_mmio(u64 val, u8 width, volatile void __iomem *addr,
			 unsigned long caller_addr, unsigned long caller_addr0)
{
	log_post_write_mmio_rs(val, width, addr, caller_addr, caller_addr0);
}
EXPORT_SYMBOL_GPL(log_post_write_mmio);

void log_read_mmio(u8 width, const volatile void __iomem *addr,
		   unsigned long caller_addr, unsigned long caller_addr0)
{
	log_read_mmio_rs(width, addr, caller_addr, caller_addr0);
}
EXPORT_SYMBOL_GPL(log_read_mmio);

void log_post_read_mmio(u64 val, u8 width, const volatile void __iomem *addr,
			unsigned long caller_addr, unsigned long caller_addr0)
{
	log_post_read_mmio_rs(val, width, addr, caller_addr, caller_addr0);
}
EXPORT_SYMBOL_GPL(log_post_read_mmio);
#else /* !CONFIG_RUST */
void log_write_mmio(u64 val, u8 width, volatile void __iomem *addr,
		    unsigned long caller_addr, unsigned long caller_addr0)
{
	trace_rwmmio_write(caller_addr, caller_addr0, val, width, addr);
}
EXPORT_SYMBOL_GPL(log_write_mmio);

void log_post_write_mmio(u64 val, u8 width, volatile void __iomem *addr,
			 unsigned long caller_addr, unsigned long caller_addr0)
{
	trace_rwmmio_post_write(caller_addr, caller_addr0, val, width, addr);
}
EXPORT_SYMBOL_GPL(log_post_write_mmio);

void log_read_mmio(u8 width, const volatile void __iomem *addr,
		   unsigned long caller_addr, unsigned long caller_addr0)
{
	trace_rwmmio_read(caller_addr, caller_addr0, width, addr);
}
EXPORT_SYMBOL_GPL(log_read_mmio);

void log_post_read_mmio(u64 val, u8 width, const volatile void __iomem *addr,
			unsigned long caller_addr, unsigned long caller_addr0)
{
	trace_rwmmio_post_read(caller_addr, caller_addr0, val, width, addr);
}
EXPORT_SYMBOL_GPL(log_post_read_mmio);
#endif /* CONFIG_RUST */

EXPORT_TRACEPOINT_SYMBOL_GPL(rwmmio_write);
EXPORT_TRACEPOINT_SYMBOL_GPL(rwmmio_post_write);
EXPORT_TRACEPOINT_SYMBOL_GPL(rwmmio_read);
EXPORT_TRACEPOINT_SYMBOL_GPL(rwmmio_post_read);

#endif /* CONFIG_TRACE_MMIO_ACCESS */
