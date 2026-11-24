/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Declarations of the *_rs C ABI entry points implemented by
 * lib/kunit/assert_rust.rs.
 *
 * lib/kunit/assert.c keeps the exported API (and the VISIBLE_IF_KUNIT
 * symbols) in one place and forwards every call to the Rust half when
 * CONFIG_RUST=y and KUnit is built-in; these declarations mirror the
 * original functions one-to-one so assert.c does not need to repeat them.
 */

#ifndef _KUNIT_ASSERT_IMPL_H
#define _KUNIT_ASSERT_IMPL_H

#include <kunit/assert.h>

#if defined(CONFIG_RUST) && IS_BUILTIN(CONFIG_KUNIT)
void kunit_assert_prologue_rs(const struct kunit_loc *loc,
			      enum kunit_assert_type type,
			      struct string_stream *stream);
void kunit_assert_print_msg_rs(const struct va_format *message,
			       struct string_stream *stream);
void kunit_fail_assert_format_rs(const struct kunit_assert *assert,
				 const struct va_format *message,
				 struct string_stream *stream);
void kunit_unary_assert_format_rs(const struct kunit_assert *assert,
				  const struct va_format *message,
				  struct string_stream *stream);
void kunit_ptr_not_err_assert_format_rs(const struct kunit_assert *assert,
					const struct va_format *message,
					struct string_stream *stream);
bool is_literal_rs(const char *text, long long value);
void kunit_binary_assert_format_rs(const struct kunit_assert *assert,
				   const struct va_format *message,
				   struct string_stream *stream);
void kunit_binary_ptr_assert_format_rs(const struct kunit_assert *assert,
				       const struct va_format *message,
				       struct string_stream *stream);
bool is_str_literal_rs(const char *text, const char *value);
void kunit_binary_str_assert_format_rs(const struct kunit_assert *assert,
				       const struct va_format *message,
				       struct string_stream *stream);
void kunit_assert_hexdump_rs(struct string_stream *stream,
			     const void *buf,
			     const void *compared_buf,
			     const size_t len);
void kunit_mem_assert_format_rs(const struct kunit_assert *assert,
				const struct va_format *message,
				struct string_stream *stream);
#endif

#endif /* _KUNIT_ASSERT_IMPL_H */
