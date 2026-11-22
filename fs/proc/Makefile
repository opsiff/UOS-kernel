# SPDX-License-Identifier: GPL-2.0
#
# Makefile for the Linux proc filesystem routines.
#

obj-y   += proc.o

CFLAGS_task_mmu.o	+= -Wno-override-init
proc-y			:= nommu.o task_nommu.o
proc-$(CONFIG_MMU)	:= task_mmu.o

proc-y       += inode.o root.o base.o generic.o array.o \
		fd.o
proc-$(CONFIG_TTY)      += proc_tty.o
proc-y	+= cmdline.o
proc-y	+= consoles.o
# fs/proc/consoles_rust.rs is the CONFIG_RUST=y half of the unit;
# fs/proc/consoles.c then builds to an empty object that only keeps the
# fs_initcall. The Rust object is linked into the same proc.o as inode.o and
# the rest of the proc core, where the fs_initcall runs the one no_mangle
# entry point, so the built-in configuration is covered (fs/proc has no
# module form).
ifeq ($(CONFIG_RUST),y)
proc-y	+= consoles_rust.o
$(obj)/consoles_rust.o: $(src)/consoles_rust.rs FORCE
	+$(call if_changed_rule,rustc_o_rs)
endif
proc-y	+= cpuinfo.o
proc-y	+= devices.o
ifneq ($(CONFIG_GENERIC_IRQ_SHOW),y)
proc-y += interrupts.o
endif
proc-y	+= loadavg.o
proc-y	+= meminfo.o
proc-y	+= stat.o
proc-y	+= uptime.o
proc-y	+= util.o
proc-y	+= version.o
proc-y	+= softirqs.o
proc-y	+= namespaces.o
proc-y	+= self.o
proc-y	+= thread_self.o
proc-$(CONFIG_SYSCTL)		+= proc_sysctl.o
proc-$(CONFIG_NET)		+= proc_net.o
proc-$(CONFIG_PROC_KCORE)	+= kcore.o
proc-$(CONFIG_PROC_VMCORE)	+= vmcore.o
proc-$(CONFIG_PRINTK)	+= kmsg.o
proc-$(CONFIG_PROC_PAGE_MONITOR)	+= page.o
proc-$(CONFIG_BOOT_CONFIG)	+= bootconfig.o
