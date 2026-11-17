// SPDX-License-Identifier: GPL-2.0-only

//! CRC-7 (poly `x^7 + x^3 + 1`, big-endian, left-aligned).
//!
//! Counterpart of C's `crc7_be()` in `lib/crc/crc7.c`.

use crate::crc::crc7table::CRC7_BE_SYNDROME_TABLE;

/// Returns the updated CRC-7 (left-aligned, lsbit always `0`).
///
/// Counterpart of C's `crc7_be(crc, buffer, len)` in `lib/crc/crc7.c`.
///
/// # Examples
///
/// ```
/// assert_eq!(kernel::crc::crc7::crc7_be(0, &[0x40, 0x00, 0x00, 0x00, 0x00]), 0x94);
/// ```
#[inline]
pub fn crc7_be(crc: u8, buffer: &[u8]) -> u8 {
    let mut crc = crc;
    for &b in buffer {
        // C: `crc = crc7_be_syndrome_table[crc ^ *buffer++]`.
        crc = CRC7_BE_SYNDROME_TABLE[(crc ^ b) as usize];
    }
    crc
}

/// crc7_be(), C ABI entry point.
///
/// # Safety
///
/// `buffer` must be valid for `len` bytes when `len` is non-zero. A `len` of
/// zero returns `crc` without dereferencing `buffer`, matching the C
/// function's `while (len--)`.
#[no_mangle]
pub unsafe extern "C" fn crc7_be_rs(crc: u8, buffer: *const u8, len: usize) -> u8 {
    if len == 0 {
        return crc;
    }
    // SAFETY: `len > 0`, so the caller handed in a buffer of at least `len`
    // bytes at `buffer` per the C ABI.
    let buffer = unsafe { core::slice::from_raw_parts(buffer, len) };
    crc7_be(crc, buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc7_be_check() {
        // CRC-7/MMC (poly 0x09) check value for "123456789", left-aligned.
        assert_eq!(crc7_be(0, b"123456789"), 0xea);
        assert_eq!(crc7_be(0, b""), 0x00);
        // SD CMD0 left-aligned CRC-7.
        assert_eq!(crc7_be(0, &[0x40, 0x00, 0x00, 0x00, 0x00]), 0x94);
    }

    #[test]
    fn crc7_be_matches_bitwise_reference() {
        // Mirrors crc_ref() in lib/crc/tests/crc_kunit.c for the crc7
        // variant: 7 bits, big-endian, poly 0x09. crc7_be() left-aligns the
        // 7-bit CRC, so the reference computes right-aligned and the two are
        // bridged by <<1 / >>1.
        fn crc7_be_ref(mut crc: u8, p: &[u8]) -> u8 {
            for &byte in p {
                for j in 0..8 {
                    crc ^= ((byte >> (7 - j)) & 1) << 6;
                    if crc & 0x40 != 0 {
                        crc = ((crc << 1) ^ 0x09) & 0x7f;
                    } else {
                        crc <<= 1;
                    }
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
        let seeds = [0u8, 1, 0x7f, 0x2a, 0x55];
        for &d in data {
            for &seed in &seeds {
                assert_eq!(crc7_be(seed << 1, d) >> 1, crc7_be_ref(seed, d));
            }
        }
    }
}
