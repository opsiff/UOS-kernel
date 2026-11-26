// SPDX-License-Identifier: GPL-2.0

//! Simple encoder primitives for ASN.1 BER/DER/CER.
//!
//! Counterpart of the six exported entry points of `lib/asn1_encoder.c`,
//! declared in `include/linux/asn1_encoder.h`.
//!
//! # Why the C file keeps the algorithm as fallback
//!
//! All six entry points are `EXPORT_SYMBOL_GPL` (`lib/asn1_encoder.c`),
//! which is what `rust/exports.c` emits, so Rust could carry the exports on
//! its own. What Rust cannot carry is the `CONFIG_RUST=n` build: the single
//! in-tree consumer `security/keys/trusted-keys/trusted_tpm2.c` (seven call
//! sites) is not gated on `RUST`:
//!
//! ```text
//! security/keys/trusted-keys/trusted_tpm2.c   (7 sites)
//! ```
//!
//! `lib/asn1_encoder.c` therefore keeps the C ABI and the original
//! implementation under `#ifndef CONFIG_RUST`, the two-state shape the other
//! merged lib units use. This is the A2 shape of the project's lib harvest
//! candidates scheme (its section 1), not the permanent C ABI of
//! `lib/sort.c` (whose exports are non-GPL and force a permanent C-side
//! implementation): all six asn1 exports are GPL-only, so the end state is
//! whole-file deletion, not a permanent shim.
//!
//! # Divergence from C
//!
//! * `WARN()` becomes `pr_warn!()`, which prints the same text without the
//!   `WARNING:` header and backtrace that `WARN()` adds.
//! * `IS_ERR(data)` is checked before the byte-distance computation; the C
//!   computes that dead distance first. The observable result is identical.
//! * `asn1_encode_oid()` computes `oid[0] * 40 + oid[1]` with explicit
//!   wrapping (C's `u32` overflow is undefined, but every in-tree caller
//!   stays in range).
//!
//! # Removal path
//!
//! The C implementation can be deleted once every consumer below is migrated.
//! Each criterion is rerunnable on the tree:
//!
//! 1. No real call sites left (comment and doc references excluded):
//!    `git grep -nwF -e asn1_encode_integer -e asn1_encode_oid -e asn1_encode_tag -e asn1_encode_octet_string -e asn1_encode_sequence -e asn1_encode_boolean -- '*.c' '*.h'`
//!    must show only `lib/asn1_encoder.c`, `include/linux/asn1_encoder.h`
//!    and pure comment or doc mentions. Current: 7 call sites in 1 `.c` file.
//! 2. No consumer includes the header:
//!    `git grep -l 'linux/asn1_encoder.h'` must list only
//!    `include/linux/asn1_encoder.h` itself.
//! 3. The object is no longer built:
//!    `git grep -n 'asn1_encoder.o' -- lib/Makefile` must print nothing
//!    (currently `lib/Makefile` line 297).
//! 4. Both files are gone: `test ! -e lib/asn1_encoder.c` and
//!    `test ! -e rust/kernel/asn1_encoder.rs`.

use core::ffi::c_int;

use crate::error::code::EINVAL;
use crate::pr_warn;

/// `MAX_ERRNO` from `include/linux/err.h` (a macro, so bindgen does not
/// generate it).
const MAX_ERRNO: isize = 4095;

/// `IS_ERR()` from `include/linux/err.h` (a macro, so bindgen does not
/// generate it): true when the address lies in the error range
/// `-MAX_ERRNO..=-1`.
fn is_err(ptr: *const u8) -> bool {
    let addr = ptr as isize;
    addr < 0 && addr >= -MAX_ERRNO
}

/// `ERR_PTR()` from `include/linux/err.h` (a macro, so bindgen does not
/// generate it): a negative errno turned into a pointer.
fn err_ptr(errno: c_int) -> *mut u8 {
    (errno as isize) as *mut u8
}

/// `_tag(UNIV, PRIM, INT)` from `include/linux/asn1.h`
/// (`ASN1_UNIV` = 0, `ASN1_PRIM` = 0, `ASN1_INT` = 2).
const TAG_INTEGER: u8 = 0x02;
/// `_tag(UNIV, PRIM, OID)` (`ASN1_OID` = 6).
const TAG_OID: u8 = 0x06;
/// `_tag(UNIV, PRIM, OTS)` (`ASN1_OTS` = 4, the octet string tag).
const TAG_OCTET_STRING: u8 = 0x04;
/// `_tag(UNIV, CONS, SEQ)` (`ASN1_CONS_BIT` = 0x20, `ASN1_SEQ` = 0x10).
const TAG_SEQUENCE: u8 = 0x30;
/// `_tag(UNIV, PRIM, BOOL)` (`ASN1_BOOL` = 1).
const TAG_BOOLEAN: u8 = 0x01;

/// `asn1_encode_length()` (lib/asn1_encoder.c, preserved in the #else
/// branch).
///
/// # Safety
///
/// `data` must point to at least `*data_len` writable bytes, per the
/// caller contract.
unsafe fn encode_length(data: *mut *mut u8, data_len: *mut c_int, len: c_int) -> c_int {
    // SAFETY: caller contract.
    if unsafe { *data_len } < 1 {
        return EINVAL.to_errno();
    }

    if len < 0 {
        // SAFETY: *data_len >= 1, checked above.
        unsafe {
            **data = 0;
            *data = (*data).add(1);
            *data_len -= 1;
        }
        return 0;
    }

    if len <= 0x7f {
        // SAFETY: *data_len >= 1.
        unsafe {
            **data = len as u8;
            *data = (*data).add(1);
            *data_len -= 1;
        }
        return 0;
    }

    // SAFETY: caller contract.
    if unsafe { *data_len } < 2 {
        return EINVAL.to_errno();
    }

    if len <= 0xff {
        // SAFETY: *data_len >= 2.
        unsafe {
            **data = 0x81;
            *(*data).add(1) = (len & 0xff) as u8;
            *data = (*data).add(2);
            *data_len -= 2;
        }
        return 0;
    }

    // SAFETY: caller contract.
    if unsafe { *data_len } < 3 {
        return EINVAL.to_errno();
    }

    if len <= 0xffff {
        // SAFETY: *data_len >= 3.
        unsafe {
            **data = 0x82;
            *(*data).add(1) = ((len >> 8) & 0xff) as u8;
            *(*data).add(2) = (len & 0xff) as u8;
            *data = (*data).add(3);
            *data_len -= 3;
        }
        return 0;
    }

    if len > 0xffffff {
        // C: WARN(len > 0xffffff, "ASN.1 length can't be > 0xffffff")
        pr_warn!("ASN.1 length can't be > 0xffffff");
        return EINVAL.to_errno();
    }

    // SAFETY: caller contract.
    if unsafe { *data_len } < 4 {
        return EINVAL.to_errno();
    }

    // SAFETY: *data_len >= 4.
    unsafe {
        **data = 0x83;
        *(*data).add(1) = ((len >> 16) & 0xff) as u8;
        *(*data).add(2) = ((len >> 8) & 0xff) as u8;
        *(*data).add(3) = (len & 0xff) as u8;
        *data = (*data).add(4);
        *data_len -= 4;
    }

    0
}

/// `asn1_encode_oid_digit()` (lib/asn1_encoder.c, preserved in the #else
/// branch).
///
/// # Safety
///
/// `data` must point to at least `*data_len` writable bytes, per the
/// caller contract.
unsafe fn encode_oid_digit(data: *mut *mut u8, data_len: *mut c_int, oid: u32) -> c_int {
    let mut start: c_int = 7 + 7 + 7 + 7;
    let mut oid = oid;

    // SAFETY: caller contract.
    if unsafe { *data_len } < 1 {
        return EINVAL.to_errno();
    }

    if oid == 0 {
        // SAFETY: *data_len >= 1.
        unsafe {
            **data = 0x80;
            *data = (*data).add(1);
            *data_len -= 1;
        }
        return 0;
    }

    while oid >> start == 0 {
        start -= 7;
    }

    while start > 0 && unsafe { *data_len } > 0 {
        // SAFETY: *data_len > 0 per the loop condition; the byte is reduced
        // from oid with the pre-decrement start, as in C.
        unsafe {
            let byte = ((oid >> start) & 0xff) as u8;
            oid -= (byte as u32) << start;
            **data = byte | 0x80;
            *data = (*data).add(1);
            *data_len -= 1;
        }
        start -= 7;
    }

    if unsafe { *data_len } > 0 {
        // SAFETY: *data_len > 0.
        unsafe {
            **data = oid as u8;
            *data = (*data).add(1);
            *data_len -= 1;
        }
        0
    } else {
        EINVAL.to_errno()
    }
}

/// `asn1_encode_integer()` (lib/asn1_encoder.c, preserved in the #else
/// branch).
///
/// # Safety
///
/// `data` must either be an error pointer or point to at least
/// `end_data - data` writable bytes, per the C contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn asn1_encode_integer_rs(
    data: *mut u8,
    end_data: *const u8,
    integer: i64,
) -> *mut u8 {
    if integer < 0 {
        // C: WARN(integer < 0, "BUG: integer encode only supports positive integers")
        pr_warn!("BUG: integer encode only supports positive integers");
        return err_ptr(EINVAL.to_errno());
    }

    if is_err(data) {
        return data;
    }

    // Mirrors C's `int data_len = end_data - data`; wrapping_sub keeps the
    // two's-complement difference when end_data < data.
    let mut data_len = (end_data as usize).wrapping_sub(data as usize) as c_int;
    let mut d = unsafe { data.add(2) };

    if data_len < 3 {
        return err_ptr(EINVAL.to_errno());
    }

    // remaining length at d (the start of the integer encoding), as in C.
    data_len -= 2;

    // SAFETY: data_len >= 3, so byte 0 is writable.
    unsafe { *data = TAG_INTEGER };

    if integer == 0 {
        // SAFETY: data_len >= 3, so d (data + 2) is writable.
        unsafe {
            *d = 0;
            d = d.add(1);
        }
    } else {
        let mut found = false;
        for i in (1..=8).rev() {
            let byte = ((integer >> (8 * (i - 1))) & 0xff) as u8;
            if !found && byte == 0 {
                continue;
            }

            if !found && (byte & 0x80) != 0 {
                // SAFETY: a byte remains, same as C's "no check needed here"
                // comment; the data_len == 0 check below catches the
                // boundary.
                unsafe {
                    *d = 0;
                    d = d.add(1);
                }
                data_len -= 1;
            }

            found = true;
            if data_len == 0 {
                return err_ptr(EINVAL.to_errno());
            }

            // SAFETY: data_len > 0.
            unsafe {
                *d = byte;
                d = d.add(1);
            }
            data_len -= 1;
        }
    }

    // SAFETY: data_len >= 3, so byte 1 is writable; the offset is the count
    // of content bytes, as in C's `data[1] = d - data - 2`.
    unsafe { *data.add(1) = (d as usize - data as usize - 2) as u8 };
    d
}

/// `asn1_encode_oid()` (lib/asn1_encoder.c, preserved in the #else branch).
///
/// # Safety
///
/// `data` must either be an error pointer or point to at least
/// `end_data - data` writable bytes, and `oid` must point to at least
/// `oid_len` readable `u32` values, per the C contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn asn1_encode_oid_rs(
    data: *mut u8,
    end_data: *const u8,
    oid: *mut u32,
    oid_len: c_int,
) -> *mut u8 {
    if oid_len < 2 {
        // C: WARN(oid_len < 2, "OID must have at least two elements")
        pr_warn!("OID must have at least two elements");
        return err_ptr(EINVAL.to_errno());
    }

    if oid_len > 32 {
        // C: WARN(oid_len > 32, "OID is too large")
        pr_warn!("OID is too large");
        return err_ptr(EINVAL.to_errno());
    }

    if is_err(data) {
        return data;
    }

    // Mirrors C's `int data_len = end_data - data`; wrapping_sub keeps the
    // two's-complement difference when end_data < data.
    let mut data_len = (end_data as usize).wrapping_sub(data as usize) as c_int;
    let mut d = unsafe { data.add(2) };

    if data_len < 3 {
        return err_ptr(EINVAL.to_errno());
    }

    // SAFETY: data_len >= 3 and oid_len >= 2, so byte 0 and oid[0..2] are
    // accessible.
    unsafe {
        *data = TAG_OID;
        // C: *d++ = oid[0] * 40 + oid[1]; wrapping per the divergence note.
        *d = ((*oid).wrapping_mul(40).wrapping_add(*oid.add(1))) as u8;
        d = d.add(1);
    }
    data_len -= 3;

    for i in 2..oid_len {
        // SAFETY: i is within the caller's oid array.
        let ret = unsafe { encode_oid_digit(&mut d, &mut data_len, *oid.add(i as usize)) };
        if ret < 0 {
            return err_ptr(ret);
        }
    }

    // SAFETY: data_len >= 3, so byte 1 is writable.
    unsafe { *data.add(1) = (d as usize - data as usize - 2) as u8 };
    d
}

/// `asn1_encode_tag()` (lib/asn1_encoder.c, preserved in the #else branch).
///
/// # Safety
///
/// `data` must either be an error pointer or point to at least
/// `end_data - data` writable bytes, and `string` must either be null or
/// point to at least `len` readable bytes, per the C contract. The recode
/// form (null `string`, `len > 0`) requires `data` to point two bytes
/// past the tag of a prior first-pass call, as in the C contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn asn1_encode_tag_rs(
    data: *mut u8,
    end_data: *const u8,
    tag: u32,
    string: *const u8,
    len: c_int,
) -> *mut u8 {
    if tag > 30 {
        // C: WARN(tag > 30, "ASN.1 tag can't be > 30")
        pr_warn!("ASN.1 tag can't be > 30");
        return err_ptr(EINVAL.to_errno());
    }

    if string.is_null() && len > 127 {
        // C: WARN(len > 127, "BUG: recode tag is too big (>127)")
        pr_warn!("BUG: recode tag is too big (>127)");
        return err_ptr(EINVAL.to_errno());
    }

    if is_err(data) {
        return data;
    }

    let mut data = data;
    // Mirrors C's `int data_len = end_data - data`; wrapping_sub keeps the
    // two's-complement difference when end_data < data.
    let mut data_len = (end_data as usize).wrapping_sub(data as usize) as c_int;

    if string.is_null() && len > 0 {
        // C: data -= 2; data_len = 2;
        // SAFETY: the recode contract, as in the C comment above the branch.
        data = unsafe { data.sub(2) };
        data_len = 2;
    }

    if data_len < 2 {
        return err_ptr(EINVAL.to_errno());
    }

    // SAFETY: data_len >= 2.
    unsafe {
        *data = 0xa0 | tag as u8;
        data = data.add(1);
    }
    data_len -= 1;

    let ret = unsafe { encode_length(&mut data, &mut data_len, len) };
    if ret < 0 {
        return err_ptr(ret);
    }

    if string.is_null() {
        return data;
    }

    if data_len < len {
        return err_ptr(EINVAL.to_errno());
    }

    // SAFETY: data_len >= len >= 0, so len bytes are writable at data, and
    // string points to len readable bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(string, data, len as usize);
        data.add(len as usize)
    }
}

/// `asn1_encode_octet_string()` (lib/asn1_encoder.c, preserved in the #else
/// branch).
///
/// # Safety
///
/// `data` must either be an error pointer or point to at least
/// `end_data - data` writable bytes, and `string` must point to at least
/// `len` readable bytes, per the C contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn asn1_encode_octet_string_rs(
    data: *mut u8,
    end_data: *const u8,
    string: *const u8,
    len: u32,
) -> *mut u8 {
    if is_err(data) {
        return data;
    }

    let mut data = data;
    // Mirrors C's `int data_len = end_data - data`; wrapping_sub keeps the
    // two's-complement difference when end_data < data.
    let mut data_len = (end_data as usize).wrapping_sub(data as usize) as c_int;

    if data_len < 2 {
        return err_ptr(EINVAL.to_errno());
    }

    // SAFETY: data_len >= 2.
    unsafe {
        *data = TAG_OCTET_STRING;
        data = data.add(1);
    }
    data_len -= 1;

    // C passes the u32 len to the int parameter of asn1_encode_length, an
    // implicit u32 to int conversion (implementation-defined wrap), mirrored
    // here.
    let ret = unsafe { encode_length(&mut data, &mut data_len, len as c_int) };
    if ret != 0 {
        return err_ptr(ret);
    }

    // C compares `data_len < len` with the u32 len, so data_len converts
    // to u32; data_len is never negative after encode_length returned 0.
    if (data_len as u32) < len {
        return err_ptr(EINVAL.to_errno());
    }

    // SAFETY: bounds checked above, string points to len readable bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(string, data, len as usize);
        data.add(len as usize)
    }
}

/// `asn1_encode_sequence()` (lib/asn1_encoder.c, preserved in the #else
/// branch).
///
/// # Safety
///
/// `data` must either be an error pointer or point to at least
/// `end_data - data` writable bytes, and `seq` must either be null or
/// point to at least `len` readable bytes, per the C contract. The recode
/// form (null `seq`, `len >= 0`) requires `data` to point two bytes
/// past the tag of a prior first-pass call, as in the C contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn asn1_encode_sequence_rs(
    data: *mut u8,
    end_data: *const u8,
    seq: *const u8,
    len: c_int,
) -> *mut u8 {
    if seq.is_null() && len > 127 {
        // C: WARN(len > 127, "BUG: recode sequence is too big (>127)")
        pr_warn!("BUG: recode sequence is too big (>127)");
        return err_ptr(EINVAL.to_errno());
    }

    if is_err(data) {
        return data;
    }

    let mut data = data;
    // Mirrors C's `int data_len = end_data - data`; wrapping_sub keeps the
    // two's-complement difference when end_data < data.
    let mut data_len = (end_data as usize).wrapping_sub(data as usize) as c_int;

    if seq.is_null() && len >= 0 {
        // C: data -= 2; data_len = 2;
        // SAFETY: the recode contract, as in the C comment above the branch.
        data = unsafe { data.sub(2) };
        data_len = 2;
    }

    if data_len < 2 {
        return err_ptr(EINVAL.to_errno());
    }

    // SAFETY: data_len >= 2.
    unsafe {
        *data = TAG_SEQUENCE;
        data = data.add(1);
    }
    data_len -= 1;

    let ret = unsafe { encode_length(&mut data, &mut data_len, len) };
    if ret != 0 {
        return err_ptr(ret);
    }

    if seq.is_null() {
        return data;
    }

    if data_len < len {
        return err_ptr(EINVAL.to_errno());
    }

    // SAFETY: data_len >= len >= 0, so len bytes are writable at data, and
    // seq points to len readable bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(seq, data, len as usize);
        data.add(len as usize)
    }
}

/// `asn1_encode_boolean()` (lib/asn1_encoder.c, preserved in the #else
/// branch).
///
/// # Safety
///
/// `data` must either be an error pointer or point to at least
/// `end_data - data` writable bytes, per the C contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn asn1_encode_boolean_rs(
    data: *mut u8,
    end_data: *const u8,
    val: bool,
) -> *mut u8 {
    if is_err(data) {
        return data;
    }

    let mut data = data;
    // Mirrors C's `int data_len = end_data - data`; wrapping_sub keeps the
    // two's-complement difference when end_data < data.
    let mut data_len = (end_data as usize).wrapping_sub(data as usize) as c_int;

    if data_len < 3 {
        return err_ptr(EINVAL.to_errno());
    }

    // SAFETY: data_len >= 3.
    unsafe {
        *data = TAG_BOOLEAN;
        data = data.add(1);
    }
    data_len -= 1;

    // C ignores the return value of asn1_encode_length(&data, &data_len, 1):
    // with data_len >= 2 it always writes one byte and returns 0.
    // SAFETY: data_len >= 2.
    unsafe { encode_length(&mut data, &mut data_len, 1) };

    // SAFETY: one byte remains (data_len >= 2 before the length byte).
    unsafe {
        *data = val as u8;
        data = data.add(1);
    }

    data
}
