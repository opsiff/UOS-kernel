# SPDX-License-Identifier: GPL-2.0-only
#
# Makefile for the Linux Coda filesystem routines.
#

obj-$(CONFIG_CODA_FS) += coda.o

coda-objs := psdev.o cache.o cnode.o inode.o dir.o file.o upcall.o \
	     coda_linux.o symlink.o pioctl.o
coda-$(CONFIG_SYSCTL) += sysctl.o

# fs/coda/sysctl_rust.rs is the CONFIG_RUST=y half of the unit;
# fs/coda/sysctl.c then builds to an empty object. It is built as
# sysctl_rust.o because kbuild picks the C rule for a sysctl.o that has both a
# .c and a .rs source next to it. The Rust object is linked into the same
# coda.o / coda.ko as psdev.o, which calls the two no_mangle entry points, so
# it works in both the built-in and the module configuration.
ifeq ($(CONFIG_RUST),y)
coda-$(CONFIG_SYSCTL) += sysctl_rust.o
$(obj)/sysctl_rust.o: $(src)/sysctl_rust.rs FORCE
	+$(call if_changed_rule,rustc_o_rs)
endif

# If you want debugging output, please uncomment the following line.

# ccflags-y := -DDEBUG -DDEBUG_SMB_MALLOC=1
