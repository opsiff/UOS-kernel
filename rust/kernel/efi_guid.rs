// SPDX-License-Identifier: GPL-2.0

//! EFI GUID helpers for on-disk formats.
//!
//! Rust counterparts of the static inline helpers in `include/linux/efi.h`:
//! `efi_guidcmp()` and `efi_guid_to_str()`. Both C functions are static
//! inline and carry no `EXPORT_SYMBOL`, so this module exposes no C ABI
//! facade; the C copies stay in place for C-only callers. The only Rust
//! caller today is the GPT parser in `block/partitions/efi_rust.rs`.

/// A 16-byte GUID exactly as stored on disk, byte order untouched.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EfiGuid(pub [u8; 16]);

/// Counterpart of C's `efi_guidcmp()`: a plain `memcmp()` over the 16
/// bytes, returning the sign of the first differing byte.
pub fn efi_guidcmp(left: &EfiGuid, right: &EfiGuid) -> i32 {
    for i in 0..16 {
        if left.0[i] != right.0[i] {
            return i32::from(left.0[i]) - i32::from(right.0[i]);
        }
    }
    0
}

/// Counterpart of C's `efi_guid_to_str()`, which prints `%pUl`: 36
/// lowercase hex characters grouped 8-4-4-4-12 plus a NUL. The first three
/// fields are little-endian and the last eight bytes are in order, exactly
/// the `guid_index` of `lib/uuid.c` ({3,2,1,0,5,4,7,6,8..15}).
pub fn efi_guid_to_str(guid: &EfiGuid, out: &mut [u8; 37]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    // guid_index of lib/uuid.c.
    const INDEX: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut o = 0usize;

    for (i, &b) in INDEX.iter().enumerate() {
        let byte = guid.0[b];
        out[o] = HEX[usize::from(byte >> 4)];
        out[o + 1] = HEX[usize::from(byte & 0x0f)];
        o += 2;
        if i == 3 || i == 5 || i == 7 || i == 9 {
            out[o] = b'-';
            o += 1;
        }
    }
    out[36] = 0;
}
