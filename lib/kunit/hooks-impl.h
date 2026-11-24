/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Declarations for hook implementations.
 *
 * These will be set as the function pointers in struct kunit_hook_table,
 * found in include/kunit/test-bug.h.
 *
 * Copyright (C) 2023, Google LLC.
 * Author: David Gow <davidgow@google.com>
 */

#ifndef _KUNIT_HOOKS_IMPL_H
#define _KUNIT_HOOKS_IMPL_H

#include <linux/spinlock_types.h>
#include <kunit/test-bug.h>

/* List of declarations. */
void __printf(3, 4) __kunit_fail_current_test_impl(const char *file,
						   int line,
						   const char *fmt, ...);
void *__kunit_get_static_stub_address_impl(struct kunit *test, void *real_fn_addr);
bool __kunit_is_suppressed_warning_impl(bool count);

#if defined(CONFIG_RUST) && IS_BUILTIN(CONFIG_KUNIT)
/*
 * Transitional: with CONFIG_RUST the suppression implementation lives in
 * bug_rust.rs; the declarations stay here so bug.c keeps the C ABI in one
 * place (include/linux/lwq.h does the same for the lwq facades).  The two
 * accessors below hand the bug.c statics to the Rust half; they are also
 * declared in rust/bindings/bindings_helper.h for the bindgen pass.
 */
struct kunit_suppressed_warning;
struct list_head *kunit_suppress_warnings_list(void);
spinlock_t *kunit_suppress_warnings_lock(void);
void *kunit_start_suppress_warning_rs(struct kunit *test);
void kunit_end_suppress_warning_rs(struct kunit *test, void *w);
void __kunit_suppress_auto_cleanup_rs(struct kunit_suppressed_warning **wp);
int kunit_suppressed_warning_count_rs(void *w);
bool kunit_has_active_suppress_warning_rs(void);
bool __kunit_is_suppressed_warning_impl_rs(bool count);
#endif

/* Code to set all of the function pointers. */
static inline void kunit_install_hooks(void)
{
	/* Install the KUnit hook functions. */
	kunit_hooks.fail_current_test = __kunit_fail_current_test_impl;
	kunit_hooks.get_static_stub_address = __kunit_get_static_stub_address_impl;
	kunit_hooks.is_suppressed_warning = __kunit_is_suppressed_warning_impl;
}

#endif /* _KUNIT_HOOKS_IMPL_H */
