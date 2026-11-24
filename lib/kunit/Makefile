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

# lib/kunit/bug_rust.rs is the CONFIG_RUST=y half of the bug.o unit;
# lib/kunit/bug.c then keeps only the EXPORT_SYMBOL_GPL()s and forwards them
# to the Rust half.  The Rust object is linked into the same kunit.o as
# bug.o, so the built-in configuration is covered.  With KUnit built as a
# module the C implementation is used even when CONFIG_RUST=y, because the
# Rust half relies on the built-in rust/helpers objects.
ifeq ($(CONFIG_RUST),y)
ifeq ($(CONFIG_KUNIT),y)
kunit-objs +=				bug_rust.o
$(obj)/bug_rust.o: $(src)/bug_rust.rs FORCE
	+$(call if_changed_rule,rustc_o_rs)
endif
endif

# lib/kunit/assert_rust.rs is the CONFIG_RUST=y half of the assert.o unit;
# lib/kunit/assert.c then keeps only the EXPORT_SYMBOL_GPL()s (and the
# VISIBLE_IF_KUNIT symbols called from assert_test.c) and forwards them to
# the Rust half.  The Rust object is linked into the same kunit.o as
# assert.o, so the built-in configuration is covered; both halves format
# through the same string_stream_add() backend.  With KUnit built as a
# module the C implementation is used even when CONFIG_RUST=y, mirroring
# the bug_rust.o gate.
ifeq ($(CONFIG_RUST),y)
ifeq ($(CONFIG_KUNIT),y)
kunit-objs +=				assert_rust.o
$(obj)/assert_rust.o: $(src)/assert_rust.rs FORCE
	+$(call if_changed_rule,rustc_o_rs)
endif
endif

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

# resource_rust.rs is the CONFIG_RUST=y half of resource.c. It is built
# as resource_rust.o because kbuild picks the C rule for a resource.o
# that has both a .c and a .rs source next to it. The Rust object is linked
# into the same kunit.o / kunit.ko as resource.o, which carries the seven
# EXPORT_SYMBOL_GPL() forwarders, so it works in both the built-in and the
# module configuration (user_alloc_rust.o precedent).
ifeq ($(CONFIG_RUST),y)
kunit-objs +=				resource_rust.o
$(obj)/resource_rust.o: $(src)/resource_rust.rs FORCE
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
