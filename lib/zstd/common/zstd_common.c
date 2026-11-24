// SPDX-License-Identifier: GPL-2.0+ OR BSD-3-Clause
/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under both the BSD-style license (found in the
 * LICENSE file in the root directory of this source tree) and the GPLv2 (found
 * in the COPYING file in the root directory of this source tree).
 * You may select, at your option, one of the above-listed licenses.
 */



/*-*************************************
*  Dependencies
***************************************/
#define ZSTD_DEPS_NEED_MALLOC
#include "error_private.h"
#include "zstd_internal.h"

#include <linux/zstd.h>

#ifdef CONFIG_RUST
/*
 * With CONFIG_RUST the implementation lives in rust/kernel/zstd_common.rs;
 * this file keeps the C ABI and forwards to the transitional zstd_*_rs
 * symbols declared in include/linux/zstd.h.  rust/exports.c publishes them
 * as GPL exports, the same license the EXPORT_SYMBOL_GPL()s in
 * lib/zstd/zstd_common_module.c use, so zstd_common.ko keeps linking when
 * CONFIG_ZSTD_COMMON=m (lib/crypto/chacha.c precedent).  With
 * CONFIG_RUST=n the original implementation below stays the fallback,
 * byte identical to the baseline body.
 */
#undef ZSTD_isError   /* defined within zstd_internal.h */
unsigned int ZSTD_versionNumber(void) { return zstd_version_number_rs(); }

const char *ZSTD_versionString(void) { return zstd_version_string_rs(); }

unsigned int ZSTD_isError(size_t code) { return zstd_is_error_rs(code); }

const char *ZSTD_getErrorName(size_t code) { return zstd_get_error_name_rs(code); }

ZSTD_ErrorCode ZSTD_getErrorCode(size_t code) { return zstd_get_error_code_rs(code); }

const char *ZSTD_getErrorString(ZSTD_ErrorCode code) { return zstd_get_error_string_rs(code); }

#else /* !CONFIG_RUST */
/*-****************************************
*  Version
******************************************/
unsigned ZSTD_versionNumber(void) { return ZSTD_VERSION_NUMBER; }

const char* ZSTD_versionString(void) { return ZSTD_VERSION_STRING; }


/*-****************************************
*  ZSTD Error Management
******************************************/
#undef ZSTD_isError   /* defined within zstd_internal.h */
/*! ZSTD_isError() :
 *  tells if a return value is an error code
 *  symbol is required for external callers */
unsigned ZSTD_isError(size_t code) { return ERR_isError(code); }

/*! ZSTD_getErrorName() :
 *  provides error code string from function result (useful for debugging) */
const char* ZSTD_getErrorName(size_t code) { return ERR_getErrorName(code); }

/*! ZSTD_getError() :
 *  convert a `size_t` function result into a proper ZSTD_errorCode enum */
ZSTD_ErrorCode ZSTD_getErrorCode(size_t code) { return ERR_getErrorCode(code); }

/*! ZSTD_getErrorString() :
 *  provides error code string from enum */
const char* ZSTD_getErrorString(ZSTD_ErrorCode code) { return ERR_getErrorString(code); }
#endif /* CONFIG_RUST */
