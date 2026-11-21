# SPDX-License-Identifier: GPL-2.0-only
obj-y	= printk.o
obj-$(CONFIG_PRINTK)	+= printk_safe.o nbcon.o
obj-$(CONFIG_A11Y_BRAILLE_CONSOLE)	+= braille.o
obj-$(CONFIG_PRINTK_INDEX)	+= index.o

obj-$(CONFIG_PRINTK)                 += printk_support.o
printk_support-y	             := printk_ringbuffer.o
printk_support-$(CONFIG_SYSCTL)	     += sysctl.o

# kernel/printk/sysctl_rust.rs is the CONFIG_RUST=y half of the unit;
# kernel/printk/sysctl.c then builds to an empty object. It is built as
# sysctl_rust.o because kbuild picks the C rule for a sysctl.o that has both a
# .c and a .rs source next to it. The Rust object lands in the same
# printk_support.o as printk_ringbuffer.o and links into vmlinux, where
# printk.o calls the one no_mangle entry point from printk_late_init(), so the
# built-in configuration is covered (kernel/printk has no module form).
ifeq ($(CONFIG_RUST),y)
printk_support-$(CONFIG_SYSCTL)	     += sysctl_rust.o
$(obj)/sysctl_rust.o: $(src)/sysctl_rust.rs FORCE
	+$(call if_changed_rule,rustc_o_rs)
endif

obj-$(CONFIG_PRINTK_RINGBUFFER_KUNIT_TEST) += printk_ringbuffer_kunit_test.o
