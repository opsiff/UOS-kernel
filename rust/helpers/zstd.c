// SPDX-License-Identifier: GPL-2.0

#include <linux/zstd.h>

/*
 * The ZSTD_VERSION_NUMBER and ZSTD_VERSION_STRING macros (include/linux/
 * zstd_lib.h:94 and :103) are preprocessor expressions, not symbols, so
 * bindgen does not emit them (M1 verified: only the ZSTD_VERSION_MAJOR /
 * MINOR / RELEASE integer literals appear).  These helpers are the
 * canonical way to reach such macros from Rust.
 */
__rust_helper unsigned int rust_helper_zstd_version_number(void)
{
	return ZSTD_VERSION_NUMBER;
}

__rust_helper const char *rust_helper_zstd_version_string(void)
{
	return ZSTD_VERSION_STRING;
}
