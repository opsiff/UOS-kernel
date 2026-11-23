// SPDX-License-Identifier: GPL-2.0
#include <linux/fault-inject.h>

/*
 * Storage and compile-time defaults of the usercopy fault attribute.
 *
 * FAULT_ATTR_INITIALIZER expands ATOMIC_INIT() and
 * RATELIMIT_STATE_INIT_DISABLED, whose nested initializers bindgen cannot
 * express, so the attribute keeps its C-side instance here, the
 * CONFIG_RUST=y counterpart of the fallback copy in
 * lib/fault-inject-usercopy.c. Every behavior runs in
 * rust/kernel/fault_inject_usercopy.rs. The helpers return the instance as
 * void * so no struct fault_attr layout enters the bindings.
 */
static struct {
	struct fault_attr attr;
} fail_usercopy = {
	.attr = FAULT_ATTR_INITIALIZER,
};

/*
 * Deliberately not __rust_helper (__always_inline): the function returns
 * the address of the file-static instance above, and clang rejects an
 * always_inline function that references an internal-linkage object with
 * -Werror,-Wstatic-in-inline. It stays an out-of-line call, which the
 * query path accepts (it already crosses one shell hop).
 */
void *rust_helper_fail_usercopy_attr(void)
{
	return &fail_usercopy.attr;
}

__rust_helper int rust_helper_setup_fault_attr(void *attr, char *str)
{
	return setup_fault_attr(attr, str);
}

__rust_helper bool rust_helper_should_fail(void *attr, long size)
{
	return should_fail(attr, size);
}

#ifdef CONFIG_FAULT_INJECTION_DEBUG_FS
__rust_helper void *rust_helper_fault_create_debugfs_attr(const char *name,
							  void *attr)
{
	return fault_create_debugfs_attr(name, NULL, attr);
}
#endif
