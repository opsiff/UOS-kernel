// SPDX-License-Identifier: GPL-2.0

#include <kunit/test-bug.h>
#include <kunit/test.h>

__rust_helper struct kunit *rust_helper_kunit_get_current_test(void)
{
	return kunit_get_current_test();
}

__rust_helper void *rust_helper_kunit_kzalloc(struct kunit *test, size_t size,
					      gfp_t gfp)
{
	return kunit_kzalloc(test, size, gfp);
}
