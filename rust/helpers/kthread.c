// SPDX-License-Identifier: GPL-2.0

#include <linux/kthread.h>

/*
 * `kthread_create()` is a variadic macro, so it cannot be called from
 * Rust. This fixed-arity wrapper is what `kunit_try_catch_run()` in
 * rust/kernel/kunit_try_catch.rs needs. The name must not contain '%'
 * conversions; the caller passes the same static
 * "kunit_try_catch_thread" the C implementation used.
 */
__rust_helper struct task_struct *
rust_helper_kthread_create(int (*threadfn)(void *data), void *data, const char *name)
{
	return kthread_create(threadfn, data, name);
}
