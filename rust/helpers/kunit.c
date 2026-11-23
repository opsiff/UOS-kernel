// SPDX-License-Identifier: GPL-2.0

/*
 * Helpers for the Rust KUnit support (rust/kernel/kunit.rs) and the static
 * stub implementation (rust/kernel/kunit/static_stub.rs).  The wrapped C
 * items are static inline functions or macros, which bindgen ignores or
 * cannot turn into callable functions.  All helpers are unconditional: they
 * cost a few bytes in the CONFIG_RUST=y, CONFIG_KUNIT=n build and keep the
 * generated helper bindings independent of the KUnit configuration.
 */

#include <kunit/test-bug.h>
#include <kunit/resource.h>
#include <linux/err.h>
#include <linux/slab.h>

__rust_helper struct kunit *rust_helper_kunit_get_current_test(void)
{
	return kunit_get_current_test();
}

__rust_helper void *rust_helper_kunit_kmalloc(size_t size, gfp_t flags)
{
	return kmalloc(size, flags);
}

__rust_helper struct kunit_resource *
rust_helper_kunit_find_resource(struct kunit *test,
				kunit_resource_match_t match, void *match_data)
{
	return kunit_find_resource(test, match, match_data);
}

__rust_helper void *rust_helper_kunit_alloc_resource(struct kunit *test,
						     kunit_resource_init_t init,
						     kunit_resource_free_t free,
						     gfp_t gfp, void *context)
{
	return kunit_alloc_resource(test, init, free, gfp, context);
}

__rust_helper void rust_helper_kunit_put_resource(struct kunit_resource *res)
{
	kunit_put_resource(res);
}

__rust_helper bool rust_helper_kunit_is_err_or_null(const void *ptr)
{
	return IS_ERR_OR_NULL(ptr);
}
