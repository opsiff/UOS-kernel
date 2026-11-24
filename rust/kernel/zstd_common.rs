// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the zstd common helpers, the C ABI facade for
//! `lib/zstd/common/zstd_common.c`.
//!
//! The C file carries the version and error management entry points of the
//! in-kernel zstd library and the `EXPORT_SYMBOL_GPL()`s live in
//! `lib/zstd/zstd_common_module.c`.  With `CONFIG_RUST=y` the C file
//! forwards to these `extern "C"` symbols, so the export shell stays the
//! ABI owner in both states.  With `CONFIG_RUST=n` the original C
//! implementation below the `#else` is used instead, so a kernel without
//! Rust support still links.
//!
//! The six entry points mirror `ZSTD_versionNumber()`
//! (lib/zstd/common/zstd_common.c:25), `ZSTD_versionString()` (:27),
//! `ZSTD_isError()` (:37), `ZSTD_getErrorName()` (:41),
//! `ZSTD_getErrorCode()` (:45) and `ZSTD_getErrorString()` (:49).
//! The error string table of `ERR_getErrorString()`
//! (lib/zstd/common/error_private.c:16-65, case table :25-62) is
//! duplicated here byte for byte: the C table stays compiled because
//! `error_private.o` is unconditionally part of `zstd_common-y`, the
//! `CONFIG_RUST=n` fallback `ZSTD_getErrorName()` below reaches it
//! through the `ERR_getErrorName()` inline, and under `CONFIG_RUST=y`
//! the `RETURN_ERROR()`/`DEBUGLOG()` paths of zstd_compress and
//! zstd_decompress still reach it when `DEBUGLEVEL >= 2` (RAWLOG is a
//! no-op otherwise, lib/zstd/common/debug.h:104), so both states keep
//! their own copy.  The table is extracted deterministically from the C
//! source by `gen-strings.py` (see the commit message), so it cannot
//! drift by transcription.
//!
//! # Removal path
//!
//! The C implementation can be deleted once the consumers no longer
//! reference it in the `CONFIG_RUST=n` configuration:
//!
//! 1. No call sites left: `git grep -nwE 'ZSTD_versionNumber|
//!    ZSTD_versionString|ZSTD_isError|ZSTD_getErrorName|ZSTD_getErrorCode|
//!    ZSTD_getErrorString' -- '*.c' '*.h'` must show only the declarations
//!    in `include/linux/zstd_lib.h`, `include/linux/zstd_errors.h` and
//!    the `#else` fallback itself.
//! 2. The object is no longer built: `git grep -n 'zstd_common.o' --
//!    lib/zstd/Makefile` must print nothing.
//! 3. The transitional `_rs` names are gone: `git grep -n
//!    'zstd_.*_rs' -- rust/ lib/` must print nothing, and the
//!    transition-symbol registry entries are removed.
//! 4. Module ABI: if out-of-tree modules still use the symbols, switch the
//!    functions to `#[export]` before deleting the C file so the
//!    GPL-only exports in ksymtab survive the deletion.
//!
//! # Divergence from C
//!
//! None.  All six functions are pure value transforms: the arithmetic and
//! the returned strings are byte identical, and there is no WARN path,
//! allocation or locking on either side.

use core::ffi::c_uint;
use core::ffi::CStr;

use crate::bindings;

/// `ZSTD_versionNumber()` (lib/zstd/common/zstd_common.c:25):
/// the library version as (major*10000 + minor*100 + release), read from
/// the same `ZSTD_VERSION_NUMBER` macro the C side returns through the
/// `rust_helper_zstd_version_number()` helper: the macro is a
/// preprocessor expression, so bindgen does not emit it (M1 verified).
///
/// # Safety
///
/// There are no safety requirements; any input value is valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zstd_version_number_rs() -> c_uint {
    // SAFETY: `zstd_version_number()` only reads the `ZSTD_VERSION_NUMBER`
    // macro on the C side; there are no safety requirements.
    unsafe { bindings::zstd_version_number() }
}

/// `ZSTD_versionString()` (lib/zstd/common/zstd_common.c:27):
/// the version as a NUL-terminated string, read from the same
/// `ZSTD_VERSION_STRING` macro the C side returns through the
/// `rust_helper_zstd_version_string()` helper (the macro stringifies
/// `ZSTD_LIB_VERSION`, which bindgen does not emit).
///
/// # Safety
///
/// There are no safety requirements; any input value is valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zstd_version_string_rs() -> *const u8 {
    // SAFETY: `zstd_version_string()` returns a pointer into a static
    // NUL-terminated string literal, valid for the whole kernel lifetime.
    unsafe { bindings::zstd_version_string() }
}

/// `ZSTD_isError()` (lib/zstd/common/zstd_common.c:37):
/// tells if a `size_t` function result is an error code.
///
/// Mirrors `ERR_isError()` (lib/zstd/common/error_private.h:45):
/// `code > ERROR(maxCode)` where `ERROR(maxCode)` is
/// `(size_t)-ZSTD_error_maxCode`.
///
/// # Safety
///
/// There are no safety requirements; any input value is valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zstd_is_error_rs(code: usize) -> c_uint {
    (code > 0usize.wrapping_sub(bindings::ZSTD_ErrorCode_ZSTD_error_maxCode as usize)) as c_uint
}

/// `ZSTD_getErrorName()` (lib/zstd/common/zstd_common.c:41):
/// the readable string for a `size_t` function result.
///
/// Mirrors `ERR_getErrorName()` (lib/zstd/common/error_private.h:65-68):
/// the string of the error code the result carries.
///
/// # Safety
///
/// There are no safety requirements; any input value is valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zstd_get_error_name_rs(code: usize) -> *const u8 {
    // SAFETY: `zstd_get_error_code_rs()` has no safety requirements, see
    // its Safety section; any input value is valid.
    error_string(unsafe { zstd_get_error_code_rs(code) })
        .to_bytes()
        .as_ptr()
}

/// `ZSTD_getErrorCode()` (lib/zstd/common/zstd_common.c:45):
/// converts a `size_t` function result into a `ZSTD_ErrorCode`.
///
/// Mirrors `ERR_getErrorCode()` (lib/zstd/common/error_private.h:47):
/// returns 0 for a success code, otherwise the wrapped negation of
/// `code` truncated to the enum width.
///
/// # Safety
///
/// There are no safety requirements; any input value is valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zstd_get_error_code_rs(code: usize) -> bindings::ZSTD_ErrorCode {
    // SAFETY: `zstd_is_error_rs()` has no safety requirements, see its
    // Safety section; any input value is valid.
    if unsafe { zstd_is_error_rs(code) } == 0 {
        return 0;
    }
    0usize.wrapping_sub(code) as bindings::ZSTD_ErrorCode
}

/// `ZSTD_getErrorString()` (lib/zstd/common/zstd_common.c:49):
/// the readable string for a `ZSTD_ErrorCode`.
///
/// The table mirrors `ERR_getErrorString()`
/// (lib/zstd/common/error_private.c:16-65, table :25-62) byte for byte; unknown codes
/// yield "Unspecified error code", the C `default:` arm.
///
/// # Safety
///
/// There are no safety requirements; any input value is valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zstd_get_error_string_rs(code: bindings::ZSTD_ErrorCode) -> *const u8 {
    error_string(code).to_bytes().as_ptr()
}

/// The `ERR_getErrorString()` table, byte identical to the C switch
/// (lib/zstd/common/error_private.c:16-65, table :25-62).  Generated by
/// `gen-strings.py` from the C source.
fn error_string(code: bindings::ZSTD_ErrorCode) -> &'static CStr {
    match code {
        // BEGIN-GENERATED-ERROR-STRINGS
        bindings::ZSTD_ErrorCode_ZSTD_error_no_error => c"No error detected",
        bindings::ZSTD_ErrorCode_ZSTD_error_GENERIC => c"Error (generic)",
        bindings::ZSTD_ErrorCode_ZSTD_error_prefix_unknown => c"Unknown frame descriptor",
        bindings::ZSTD_ErrorCode_ZSTD_error_version_unsupported => c"Version not supported",
        bindings::ZSTD_ErrorCode_ZSTD_error_frameParameter_unsupported => {
            c"Unsupported frame parameter"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_frameParameter_windowTooLarge => {
            c"Frame requires too much memory for decoding"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_corruption_detected => c"Data corruption detected",
        bindings::ZSTD_ErrorCode_ZSTD_error_checksum_wrong => {
            c"Restored data doesn't match checksum"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_literals_headerWrong => {
            c"Header of Literals' block doesn't respect format specification"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_parameter_unsupported => c"Unsupported parameter",
        bindings::ZSTD_ErrorCode_ZSTD_error_parameter_combination_unsupported => {
            c"Unsupported combination of parameters"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_parameter_outOfBound => c"Parameter is out of bound",
        bindings::ZSTD_ErrorCode_ZSTD_error_init_missing => c"Context should be init first",
        bindings::ZSTD_ErrorCode_ZSTD_error_memory_allocation => {
            c"Allocation error : not enough memory"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_workSpace_tooSmall => {
            c"workSpace buffer is not large enough"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_stage_wrong => {
            c"Operation not authorized at current processing stage"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_tableLog_tooLarge => {
            c"tableLog requires too much memory : unsupported"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_maxSymbolValue_tooLarge => {
            c"Unsupported max Symbol Value : too large"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_maxSymbolValue_tooSmall => {
            c"Specified maxSymbolValue is too small"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_cannotProduce_uncompressedBlock => {
            c"This mode cannot generate an uncompressed block"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_stabilityCondition_notRespected => {
            c"pledged buffer stability condition is not respected"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_dictionary_corrupted => c"Dictionary is corrupted",
        bindings::ZSTD_ErrorCode_ZSTD_error_dictionary_wrong => c"Dictionary mismatch",
        bindings::ZSTD_ErrorCode_ZSTD_error_dictionaryCreation_failed => {
            c"Cannot create Dictionary from provided samples"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_dstSize_tooSmall => c"Destination buffer is too small",
        bindings::ZSTD_ErrorCode_ZSTD_error_srcSize_wrong => c"Src size is incorrect",
        bindings::ZSTD_ErrorCode_ZSTD_error_dstBuffer_null => {
            c"Operation on NULL destination buffer"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_noForwardProgress_destFull => {
            c"Operation made no progress over multiple calls, due to output buffer being full"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_noForwardProgress_inputEmpty => {
            c"Operation made no progress over multiple calls, due to input being empty"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_frameIndex_tooLarge => c"Frame index is too large",
        bindings::ZSTD_ErrorCode_ZSTD_error_seekableIO => {
            c"An I/O error occurred when reading/seeking"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_dstBuffer_wrong => c"Destination buffer is wrong",
        bindings::ZSTD_ErrorCode_ZSTD_error_srcBuffer_wrong => c"Source buffer is wrong",
        bindings::ZSTD_ErrorCode_ZSTD_error_sequenceProducer_failed => {
            c"Block-level external sequence producer returned an error code"
        }
        bindings::ZSTD_ErrorCode_ZSTD_error_externalSequences_invalid => {
            c"External sequences are not valid"
        }
        _ => c"Unspecified error code",
        // END-GENERATED-ERROR-STRINGS
    }
}
