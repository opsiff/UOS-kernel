// SPDX-License-Identifier: GPL-2.0

#ifdef CONFIG_KUNIT
#include <kunit/resource.h>
#include <kunit/test-bug.h>
#include <kunit/test.h>
#include <linux/err.h>
#include <linux/mm.h>
#include <linux/slab.h>

__rust_helper struct kunit *rust_helper_kunit_get_current_test(void)
{
	return kunit_get_current_test();
}

__rust_helper void *rust_helper_kunit_kzalloc(struct kunit *test, size_t size,
					      gfp_t gfp)
{
	return kunit_kzalloc(test, size, gfp);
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
__rust_helper void rust_helper_kunit_set_task_size(struct mm_struct *mm)
{
	mm->task_size = TASK_SIZE;
}
#endif /* CONFIG_KUNIT */
