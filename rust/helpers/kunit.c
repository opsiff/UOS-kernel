// SPDX-License-Identifier: GPL-2.0

#include <kunit/test.h>
#include <kunit/test-bug.h>

__rust_helper struct kunit *rust_helper_kunit_get_current_test(void)
{
	return kunit_get_current_test();
}

/*
 * `kunit_err()` is a variadic macro, so the four error-reporting call
 * sites of `kunit_try_catch_run()` (lib/kunit/try-catch.c) are wrapped
 * here verbatim: the Rust implementation picks the message, the C side
 * keeps the exact `kunit_err()` printk shape.
 */
__rust_helper void rust_helper_kunit_try_catch_fault_loc(struct kunit *test,
							 const char *file, int line)
{
	kunit_err(test, "try faulted: last line seen %s:%d\n", file, line);
}

__rust_helper void rust_helper_kunit_try_catch_fault(struct kunit *test)
{
	kunit_err(test, "try faulted\n");
}

__rust_helper void rust_helper_kunit_try_catch_timeout(struct kunit *test)
{
	kunit_err(test, "try timed out\n");
}

__rust_helper void rust_helper_kunit_try_catch_unknown(struct kunit *test,
						       int exit_code)
{
	kunit_err(test, "Unknown error: %d\n", exit_code);
}
