// SPDX-License-Identifier: GPL-2.0-only

//! CRC-CCITT (poly `0x1021`, reflected `0x8408`).
//!
//! Counterpart of C's `crc_ccitt()` in `lib/crc/crc-ccitt.c`.

use crate::crc::crc_ccitttable::CRC_CCITT_TABLE;

/// Returns the updated CRC-CCITT over `buffer` seeded with `crc`.
///
/// Counterpart of C's `crc_ccitt()` in `lib/crc/crc-ccitt.c`.
///
/// # Examples
///
/// ```
/// assert_eq!(kernel::crc::crc_ccitt::crc_ccitt(0xffff, b"123456789"), 0x6f91);
/// ```
#[inline]
pub fn crc_ccitt(mut crc: u16, buffer: &[u8]) -> u16 {
    // C: `crc = (crc >> 8) ^ crc_ccitt_table[(crc ^ *buffer++) & 0xff]`.
    for &c in buffer {
        crc = (crc >> 8) ^ CRC_CCITT_TABLE[((crc ^ c as u16) & 0xff) as usize];
    }
    crc
}

/// crc_ccitt(), C ABI entry point.
///
/// # Safety
///
/// `buffer` must be valid for `len` bytes when `len` is non-zero. A `len` of
/// zero short-circuits before any dereference, matching the C function's
/// `while (len--)`.
#[no_mangle]
pub unsafe extern "C" fn crc_ccitt_rs(crc: u16, buffer: *const u8, len: usize) -> u16 {
    if len == 0 {
        return crc;
    }
    // SAFETY: `len > 0`, so the caller handed in a buffer of at least `len`
    // bytes at `buffer` per the C ABI.
    let buffer = unsafe { core::slice::from_raw_parts(buffer, len) };
    crc_ccitt(crc, buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_ccitt_check() {
        // CRC-CCITT (X.25) check value for "123456789", seeded with 0xffff.
        assert_eq!(crc_ccitt(0xffff, b"123456789"), 0x6f91);
        // CRC-16/KERMIT check value for "123456789", seeded with 0x0000.
        assert_eq!(crc_ccitt(0x0000, b"123456789"), 0x2189);
        assert_eq!(crc_ccitt(0xffff, b""), 0xffff);
        assert_eq!(crc_ccitt(0x0000, b""), 0x0000);
    }

    #[test]
    fn crc_ccitt_matches_bitwise_reference() {
        // Mirrors the bit-at-a-time reflected CRC-CCITT reference for poly
        // 0x8408 (the reflected form of 0x1021).
        fn crc_ccitt_ref(mut crc: u16, p: &[u8]) -> u16 {
            for &byte in p {
                for j in 0..8 {
                    crc ^= u16::from((byte >> j) & 1);
                    crc = (crc >> 1) ^ if crc & 1 != 0 { 0x8408 } else { 0 };
                }
            }
            crc
        }

        let data: &[&[u8]] = &[
            b"",
            b"a",
            b"123456789",
            b"The quick brown fox jumps over the lazy dog",
            &[0xff, 0x00, 0x55, 0xaa, 0x01, 0xfe],
        ];
        let seeds = [0u16, 1, 0xffff, 0x1234, 0xdead];
        for &d in data {
            for &seed in &seeds {
                assert_eq!(crc_ccitt(seed, d), crc_ccitt_ref(seed, d));
            }
        }
    }
}
