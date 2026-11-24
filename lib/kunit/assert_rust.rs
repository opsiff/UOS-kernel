// SPDX-License-Identifier: GPL-2.0

//! `CONFIG_RUST=y` implementation of the KUnit assertion and expectation
//! serialization unit in `lib/kunit/assert.c`.
//!
//! `lib/kunit/assert.c` keeps the `EXPORT_SYMBOL_GPL()`s (and the
//! `VISIBLE_IF_KUNIT` symbols still called from `lib/kunit/assert_test.c`)
//! in every state and forwards them to the `*_rs` C ABI symbols below; with
//! `CONFIG_RUST=n` (or KUnit built as a module) the original C
//! implementation in that file is used instead, so a kernel without Rust
//! support still links.  Both halves format through the same
//! `string_stream_add()` backend, so the produced text is byte-identical
//! across the two states.  The M1 bindgen face maps `const char *` to
//! `*const u8` (-funsigned-char), so every string face below is typed
//! `*const u8`; it is ABI-identical to the C `const char *`.

use core::ffi::{c_long, c_longlong, c_uint, c_ulonglong, c_void};

use kernel::bindings;
use kernel::container_of;

/// `%lld` formatting from `is_literal()` in `lib/kunit/assert.c`, written
/// into a caller-provided stack buffer without allocation.  Mirrors
/// `snprintf(NULL, 0, "%lld", value)` for the returned length and
/// `snprintf(buffer, len + 1, "%lld", value)` for the digits, including the
/// `LLONG_MIN` edge case (`unsigned_abs()` covers it where the C
/// implementation formats the promoted unsigned magnitude).
fn fmt_lld(value: c_longlong, buf: &mut [u8]) -> usize {
    let mut digits = [0u8; 20];
    let mut u = value.unsigned_abs();
    let mut n = 0;
    loop {
        digits[n] = b'0' + (u % 10) as u8;
        u /= 10;
        n += 1;
        if u == 0 {
            break;
        }
    }
    let mut pos = 0;
    if value < 0 {
        buf[0] = b'-';
        pos = 1;
    }
    while n > 0 {
        n -= 1;
        buf[pos] = digits[n];
        pos += 1;
    }
    pos
}

/// `is_literal()` from `lib/kunit/assert.c`: `text` equals the decimal
/// representation of `value` (byte-for-byte, including the terminating
/// NUL), checked without allocation.
///
/// # Safety
///
/// `text` must point to a NUL-terminated string.  The C side declares
/// `const char *`; the u8 face is the -funsigned-char bindgen mapping and is
/// ABI-identical.
#[no_mangle]
pub unsafe extern "C" fn is_literal_rs(text: *const u8, value: c_longlong) -> bool {
    let mut buf = [0u8; 24];

    let n = fmt_lld(value, &mut buf);
    // SAFETY: `text` is NUL-terminated per the C contract; `n` is at most
    // 20 (`LLONG_MIN` is "-9223372036854775808"), so the reads below stay
    // inside the caller's string and `buf`.
    let t = text;
    for i in 0..n {
        // SAFETY: `i < n` and `text` holds at least `n` bytes.
        if unsafe { *t.add(i) } != buf[i] {
            return false;
        }
    }
    // SAFETY: the byte at `t.add(n)` is the NUL required by `strlen(text)
    // == len` in the C implementation.
    unsafe { *t.add(n) == 0 }
}

/// `is_str_literal()` from `lib/kunit/assert.c`: `text` is a quoted
/// string literal whose content equals `value`.
///
/// # Safety
///
/// `text` and `value` must point to NUL-terminated strings.  The C side
/// declares `const char *`; the u8 face is ABI-identical.
#[no_mangle]
pub unsafe extern "C" fn is_str_literal_rs(text: *const u8, value: *const u8) -> bool {
    // SAFETY: both pointers are NUL-terminated per the C contract.
    let t = text;
    let v = value;
    let mut len = 0usize;
    // SAFETY: NUL-terminated, so the scan terminates.
    while unsafe { *t.add(len) } != 0 {
        len += 1;
    }
    if len < 2 {
        return false;
    }
    // SAFETY: `len >= 2`.
    if unsafe { *t } != b'"' || unsafe { *t.add(len - 1) } != b'"' {
        return false;
    }
    // SAFETY: compares `len - 2` bytes, mirroring `strncmp(text + 1,
    // value, len - 2)` in the C implementation.
    for i in 0..(len - 2) {
        if unsafe { *t.add(1 + i) } != unsafe { *v.add(i) } {
            return false;
        }
    }
    true
}

/// `MAX_ERRNO` guard from `include/linux/err.h`, mirroring `IS_ERR()`.
fn is_err_ptr(ptr: *const c_void) -> bool {
    (ptr as usize) >= (-4095isize as usize)
}

/// `kunit_assert_prologue()`, C ABI entry point, see
/// `include/kunit/assert.h`.
#[no_mangle]
pub unsafe extern "C" fn kunit_assert_prologue_rs(
    loc: *const bindings::kunit_loc,
    type_: bindings::kunit_assert_type,
    stream: *mut bindings::string_stream,
) {
    let expect_or_assert: *const u8 = match type_ {
        bindings::kunit_assert_type_KUNIT_EXPECTATION => c"EXPECTATION".as_ptr().cast::<u8>(),
        bindings::kunit_assert_type_KUNIT_ASSERTION => c"ASSERTION".as_ptr().cast::<u8>(),
        // The C switch has no default branch: it passes NULL, which %s
        // renders as "(null)".
        _ => core::ptr::null(),
    };
    // SAFETY: `stream` is a valid `struct string_stream` and `loc` points
    // to a valid `kunit_loc`; `expect_or_assert` is NUL-terminated (or
    // NULL, like the C default) and the variadic call matches the format
    // specifiers `%s`, `%s` and `%d`.
    unsafe {
        bindings::string_stream_add(
            stream,
            c"%s FAILED at %s:%d
".as_ptr().cast::<u8>(),
            expect_or_assert,
            (*loc).file,
            (*loc).line,
        );
    }
}

/// `kunit_assert_print_msg()`, C ABI entry point, see
/// `include/kunit/assert.h`.
///
/// # Safety
///
/// `message` must be non-NULL (the `__kunit_do_failed_assertion()` call
/// chain always passes a stack `va_format`), and `stream` must be a
/// valid `struct string_stream`.
#[no_mangle]
pub unsafe extern "C" fn kunit_assert_print_msg_rs(
    message: *const bindings::va_format,
    stream: *mut bindings::string_stream,
) {
    // SAFETY: `message` is valid per the contract; `(*message).fmt` may
    // be NULL (KUNIT macros allow it), which mirrors the C `if
    // (message->fmt)` check.
    if !unsafe { (*message).fmt }.is_null() {
        // SAFETY: `stream` is valid and the variadic call passes the
        // `va_format` pointer for the `%pV` specifier.
        unsafe {
            bindings::string_stream_add(stream, c"
%pV".as_ptr().cast::<u8>(), message);
        }
    }
}

/// `kunit_fail_assert_format()`, C ABI entry point, see
/// `include/kunit/assert.h`.
#[no_mangle]
pub unsafe extern "C" fn kunit_fail_assert_format_rs(
    _assert: *const bindings::kunit_assert,
    message: *const bindings::va_format,
    stream: *mut bindings::string_stream,
) {
    // SAFETY: `stream` is valid and the variadic call passes the caller
    // `va_format` pointer for the `%pV` specifier, like the C body.
    unsafe {
        bindings::string_stream_add(stream, c"%pV".as_ptr().cast::<u8>(), message);
    }
}

/// `kunit_unary_assert_format()`, C ABI entry point, see
/// `include/kunit/assert.h`.
#[no_mangle]
pub unsafe extern "C" fn kunit_unary_assert_format_rs(
    assert: *const bindings::kunit_assert,
    message: *const bindings::va_format,
    stream: *mut bindings::string_stream,
) {
    // SAFETY: `assert` points to the `assert` member of a
    // `kunit_unary_assert`, exactly like the C `container_of()`.
    let unary = unsafe { container_of!(assert, bindings::kunit_unary_assert, assert) };
    // SAFETY: `stream` is valid; `condition` is a NUL-terminated string
    // literal captured by the KUNIT macros; the variadic call matches the
    // `%s` specifier.
    unsafe {
        if (*unary).expected_true {
            bindings::string_stream_add(
                stream,
                c"    Expected %s to be true, but is false
".as_ptr().cast::<u8>(),
                (*unary).condition,
            );
        } else {
            bindings::string_stream_add(
                stream,
                c"    Expected %s to be false, but is true
".as_ptr().cast::<u8>(),
                (*unary).condition,
            );
        }
        // SAFETY: covered by the enclosing unsafe block.
        kunit_assert_print_msg_rs(message, stream);
    }
}

/// `kunit_ptr_not_err_assert_format()`, C ABI entry point, see
/// `include/kunit/assert.h`.
#[no_mangle]
pub unsafe extern "C" fn kunit_ptr_not_err_assert_format_rs(
    assert: *const bindings::kunit_assert,
    message: *const bindings::va_format,
    stream: *mut bindings::string_stream,
) {
    // SAFETY: `assert` points to the `assert` member of a
    // `kunit_ptr_not_err_assert`.
    let ptr = unsafe { container_of!(assert, bindings::kunit_ptr_not_err_assert, assert) };
    // SAFETY: `stream` is valid; `text` is NUL-terminated; the variadic
    // calls match their specifiers (`%s` and `%ld`).
    unsafe {
        let value = (*ptr).value;
        if value.is_null() {
            bindings::string_stream_add(
                stream,
                c"    Expected %s is not null, but is
".as_ptr().cast::<u8>(),
                (*ptr).text,
            );
        } else if is_err_ptr(value) {
            bindings::string_stream_add(
                stream,
                c"    Expected %s is not error, but is: %ld
".as_ptr().cast::<u8>(),
                (*ptr).text,
                value as isize as c_long,
            );
        }
        // SAFETY: covered by the enclosing unsafe block.
        kunit_assert_print_msg_rs(message, stream);
    }
}

/// `kunit_binary_assert_format()`, C ABI entry point, see
/// `include/kunit/assert.h`.
#[no_mangle]
pub unsafe extern "C" fn kunit_binary_assert_format_rs(
    assert: *const bindings::kunit_assert,
    message: *const bindings::va_format,
    stream: *mut bindings::string_stream,
) {
    // SAFETY: `assert` points to the `assert` member of a
    // `kunit_binary_assert`.
    let binary = unsafe { container_of!(assert, bindings::kunit_binary_assert, assert) };
    // SAFETY: `text` and its three strings are the macro-captured literals;
    // the variadic calls match their specifiers.
    unsafe {
        let text = (*binary).text;
        bindings::string_stream_add(
            stream,
            c"    Expected %s %s %s, but
".as_ptr().cast::<u8>(),
            (*text).left_text,
            (*text).operation,
            (*text).right_text,
        );
        // SAFETY: covered by the enclosing unsafe block.
        if !is_literal_rs((*text).left_text, (*binary).left_value) {
            bindings::string_stream_add(
                stream,
                c"        %s == %lld (0x%llx)
".as_ptr().cast::<u8>(),
                (*text).left_text,
                (*binary).left_value,
                (*binary).left_value as c_ulonglong,
            );
        }
        // SAFETY: covered by the enclosing unsafe block.
        if !is_literal_rs((*text).right_text, (*binary).right_value) {
            bindings::string_stream_add(
                stream,
                c"        %s == %lld (0x%llx)".as_ptr().cast::<u8>(),
                (*text).right_text,
                (*binary).right_value,
                (*binary).right_value as c_ulonglong,
            );
        }
        // SAFETY: see kunit_assert_print_msg_rs().
        kunit_assert_print_msg_rs(message, stream);
    }
}

/// `kunit_binary_ptr_assert_format()`, C ABI entry point, see
/// `include/kunit/assert.h`.
#[no_mangle]
pub unsafe extern "C" fn kunit_binary_ptr_assert_format_rs(
    assert: *const bindings::kunit_assert,
    message: *const bindings::va_format,
    stream: *mut bindings::string_stream,
) {
    // SAFETY: `assert` points to the `assert` member of a
    // `kunit_binary_ptr_assert`.
    let binary = unsafe { container_of!(assert, bindings::kunit_binary_ptr_assert, assert) };
    // SAFETY: the captured strings are NUL-terminated; the `%px` specifiers
    // take the pointer values as `void *`.
    unsafe {
        let text = (*binary).text;
        bindings::string_stream_add(
            stream,
            c"    Expected %s %s %s, but
".as_ptr().cast::<u8>(),
            (*text).left_text,
            (*text).operation,
            (*text).right_text,
        );
        bindings::string_stream_add(
            stream,
            c"        %s == %px
".as_ptr().cast::<u8>(),
            (*text).left_text,
            (*binary).left_value,
        );
        bindings::string_stream_add(
            stream,
            c"        %s == %px".as_ptr().cast::<u8>(),
            (*text).right_text,
            (*binary).right_value,
        );
        // SAFETY: see kunit_assert_print_msg_rs().
        kunit_assert_print_msg_rs(message, stream);
    }
}

/// `kunit_binary_str_assert_format()`, C ABI entry point, see
/// `include/kunit/assert.h`.
#[no_mangle]
pub unsafe extern "C" fn kunit_binary_str_assert_format_rs(
    assert: *const bindings::kunit_assert,
    message: *const bindings::va_format,
    stream: *mut bindings::string_stream,
) {
    // SAFETY: `assert` points to the `assert` member of a
    // `kunit_binary_str_assert`.
    let binary = unsafe { container_of!(assert, bindings::kunit_binary_str_assert, assert) };
    // SAFETY: the captured strings are NUL-terminated; the variadic calls
    // match their `%s` specifiers.
    unsafe {
        let text = (*binary).text;
        bindings::string_stream_add(
            stream,
            c"    Expected %s %s %s, but
".as_ptr().cast::<u8>(),
            (*text).left_text,
            (*text).operation,
            (*text).right_text,
        );
        // SAFETY: covered by the enclosing unsafe block.
        if !is_str_literal_rs((*text).left_text, (*binary).left_value) {
            bindings::string_stream_add(
                stream,
                c"        %s == \"%s\"
".as_ptr().cast::<u8>(),
                (*text).left_text,
                (*binary).left_value,
            );
        }
        // SAFETY: covered by the enclosing unsafe block.
        if !is_str_literal_rs((*text).right_text, (*binary).right_value) {
            bindings::string_stream_add(
                stream,
                c"        %s == \"%s\"".as_ptr().cast::<u8>(),
                (*text).right_text,
                (*binary).right_value,
            );
        }
        // SAFETY: see kunit_assert_print_msg_rs().
        kunit_assert_print_msg_rs(message, stream);
    }
}

/// `kunit_assert_hexdump()`, C ABI entry point, see
/// `include/kunit/assert.h`.
///
/// # Safety
///
/// `stream` must be a valid `struct string_stream`; `buf` and
/// `compared_buf` must be readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn kunit_assert_hexdump_rs(
    stream: *mut bindings::string_stream,
    buf: *const c_void,
    compared_buf: *const c_void,
    len: usize,
) {
    let b1 = buf.cast::<u8>();
    let b2 = compared_buf.cast::<u8>();
    // SAFETY: `stream` is valid; the two byte sequences are readable for
    // `len` bytes; the variadic call passes the byte promoted to
    // `unsigned int` for the `%02x` specifier, like the C `%02x` with
    // the u8 arguments.
    unsafe {
        bindings::string_stream_add(stream, c"        ".as_ptr().cast::<u8>());
        for i in 0..len {
            // SAFETY: `i < len`; covered by the enclosing unsafe block.
            let x = *b1.add(i);
            let y = *b2.add(i);
            if i % 16 == 0 && i != 0 {
                bindings::string_stream_add(stream, c"
        ".as_ptr().cast::<u8>());
            }
            if x != y {
                bindings::string_stream_add(stream, c"<%02x>".as_ptr().cast::<u8>(), x as c_uint);
            } else {
                bindings::string_stream_add(stream, c" %02x ".as_ptr().cast::<u8>(), x as c_uint);
            }
        }
    }
}

/// `kunit_mem_assert_format()`, C ABI entry point, see
/// `include/kunit/assert.h`.
#[no_mangle]
pub unsafe extern "C" fn kunit_mem_assert_format_rs(
    assert: *const bindings::kunit_assert,
    message: *const bindings::va_format,
    stream: *mut bindings::string_stream,
) {
    // SAFETY: `assert` points to the `assert` member of a
    // `kunit_mem_assert`.
    let mem = unsafe { container_of!(assert, bindings::kunit_mem_assert, assert) };
    // SAFETY: `stream` is valid; the captured strings are NUL-terminated;
    // the byte regions are readable for `size` bytes.
    unsafe {
        let text = (*mem).text;
        let left = (*mem).left_value;
        let right = (*mem).right_value;
        let size = (*mem).size;
        if left.is_null() {
            bindings::string_stream_add(
                stream,
                c"    Expected %s is not null, but is
".as_ptr().cast::<u8>(),
                (*text).left_text,
            );
        } else if right.is_null() {
            bindings::string_stream_add(
                stream,
                c"    Expected %s is not null, but is
".as_ptr().cast::<u8>(),
                (*text).right_text,
            );
        } else {
            bindings::string_stream_add(
                stream,
                c"    Expected %s %s %s, but
".as_ptr().cast::<u8>(),
                (*text).left_text,
                (*text).operation,
                (*text).right_text,
            );
            bindings::string_stream_add(
                stream,
                c"        %s ==
".as_ptr().cast::<u8>(),
                (*text).left_text,
            );
            // SAFETY: covered by the enclosing unsafe block.
            kunit_assert_hexdump_rs(stream, left, right, size);
            bindings::string_stream_add(stream, c"
".as_ptr().cast::<u8>());
            bindings::string_stream_add(
                stream,
                c"        %s ==
".as_ptr().cast::<u8>(),
                (*text).right_text,
            );
            // SAFETY: covered by the enclosing unsafe block.
            kunit_assert_hexdump_rs(stream, right, left, size);
            // SAFETY: see kunit_assert_print_msg_rs().
            kunit_assert_print_msg_rs(message, stream);
        }
    }
}
