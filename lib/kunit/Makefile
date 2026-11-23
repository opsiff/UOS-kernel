obj-$(CONFIG_KUNIT) +=			kunit.o

kunit-objs +=				test.o \
					resource.o \
					user_alloc.o \
					static_stub.o \
					string-stream.o \
					assert.o \
					try-catch.o \
					executor.o \
					attributes.o \
					device.o \
					platform.o \
					fwnode.o \
					bug.o

ifeq ($(CONFIG_KUNIT_DEBUGFS),y)
kunit-objs +=				debugfs.o
endif

# user_alloc_rust.rs is the CONFIG_RUST=y half of user_alloc.c. It is built
# as user_alloc_rust.o because kbuild picks the C rule for a user_alloc.o
# that has both a .c and a .rs source next to it. The Rust object is linked
# into the same kunit.o / kunit.ko as user_alloc.o, which carries the two
# EXPORT_SYMBOL_GPL() forwarders, so it works in both the built-in and the
# module configuration (fs/fuse/sysctl_rust.o precedent).
ifeq ($(CONFIG_RUST),y)
kunit-objs +=				user_alloc_rust.o
$(obj)/user_alloc_rust.o: $(src)/user_alloc_rust.rs FORCE
	+$(call if_changed_rule,rustc_o_rs)
endif

# KUnit 'hooks' are built-in even when KUnit is built as a module.
obj-$(if $(CONFIG_KUNIT),y) +=		hooks.o

obj-$(CONFIG_KUNIT_TEST) +=		kunit-test.o
obj-$(CONFIG_KUNIT_TEST) +=		platform-test.o
obj-$(CONFIG_KUNIT_TEST) +=		backtrace-suppression-test.o

# string-stream-test compiles built-in only.
ifeq ($(CONFIG_KUNIT_TEST),y)
obj-$(CONFIG_KUNIT_TEST) +=		string-stream-test.o
obj-$(CONFIG_KUNIT_TEST) +=		assert_test.o
endif

obj-$(CONFIG_KUNIT_EXAMPLE_TEST) +=	kunit-example-test.o
