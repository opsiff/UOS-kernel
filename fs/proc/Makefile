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

# fs/proc/loadavg_rust.rs is the CONFIG_RUST=y half of the unit;
# fs/proc/loadavg.c then builds to an empty object. It is built as
# loadavg_rust.o because kbuild picks the C rule for a loadavg.o that has both
# a .c and a .rs source next to it. The Rust object lands in the same built-in
# proc.o as the other /proc entries.
ifeq ($(CONFIG_RUST),y)
proc-y	+= loadavg_rust.o
$(obj)/loadavg_rust.o: $(src)/loadavg_rust.rs FORCE
	+$(call if_changed_rule,rustc_o_rs)
endif

proc-y	+= meminfo.o
proc-y	+= stat.o
proc-y	+= uptime.o
proc-y	+= util.o
proc-y	+= version.o

# fs/proc/version_rust.rs is the CONFIG_RUST=y half of the unit;
# fs/proc/version.c then builds to an empty object. The Rust source is named
# version_rust.rs so kbuild picks the Rust rule for version_rust.o instead of
# the C rule for a version.o that has both a .c and a .rs source next to it.
ifeq ($(CONFIG_RUST),y)
proc-y				+= version_rust.o
$(obj)/version_rust.o: $(src)/version_rust.rs FORCE
	+$(call if_changed_rule,rustc_o_rs)
endif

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

# fs/proc/uptime.rs is the CONFIG_RUST=y half of the unit; fs/proc/uptime.c
# then builds to an empty object. It is built as uptime_rust.o because kbuild
# picks the C rule for an uptime.o that has both a .c and a .rs source next to
# it.
ifeq ($(CONFIG_RUST),y)
proc-y	+= uptime_rust.o
$(obj)/uptime_rust.o: $(src)/uptime.rs FORCE
	+$(call if_changed_rule,rustc_o_rs)
endif
