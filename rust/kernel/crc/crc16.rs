// SPDX-License-Identifier: GPL-2.0-only

//! CRC-16 (poly `0x8005`, reflected, init `0`).
//!
//! Counterpart of C's `crc16()` in `lib/crc/crc16.c`.

use crate::crc::crc16table::CRC16_TABLE;

/// Returns the updated CRC-16 over `data`.
///
/// Counterpart of C's `crc16(crc, p, len)` in `lib/crc/crc16.c`.
///
/// # Examples
///
/// ```
/// assert_eq!(kernel::crc::crc16::crc16(0, b"123456789"), 0xBB3D);
/// ```
#[inline]
pub fn crc16(crc: u16, data: &[u8]) -> u16 {
    let mut crc = crc;
    for &b in data {
        // C: `crc = (crc >> 8) ^ crc16_table[(crc & 0xff) ^ *p++]`.
        crc = (crc >> 8) ^ CRC16_TABLE[((crc & 0xff) as u8 ^ b) as usize];
    }
    crc
}

/// crc16(), C ABI entry point.
///
/// # Safety
///
/// `p` must be valid for `len` bytes when `len` is non-zero. A `len` of zero
/// short-circuits before any dereference, matching the C function's
/// `while (len--)`.
#[no_mangle]
pub unsafe extern "C" fn crc16_rs(crc: u16, p: *const u8, len: usize) -> u16 {
    if len == 0 {
        return crc;
    }
    // SAFETY: `len > 0`, so the caller handed in a buffer of at least `len`
    // bytes at `p` per the C ABI.
    let p = unsafe { core::slice::from_raw_parts(p, len) };
    crc16(crc, p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_check() {
        // CRC-16/ARC check value for "123456789".
        assert_eq!(crc16(0, b"123456789"), 0xBB3D);
        assert_eq!(crc16(0, b""), 0x0000);
        assert_eq!(crc16(0, b"A"), 0x30C0);
    }

    #[test]
    fn crc16_matches_bitwise_reference() {
        // Mirrors crc_ref() in lib/crc/tests/crc_kunit.c for the crc16
        // variant: 16 bits, little-endian, poly 0xa001.
        fn crc16_ref(mut crc: u16, p: &[u8]) -> u16 {
            for &byte in p {
                for j in 0..8 {
                    crc ^= u16::from((byte >> j) & 1);
                    crc = (crc >> 1) ^ if crc & 1 != 0 { 0xa001 } else { 0 };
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
                assert_eq!(crc16(seed, d), crc16_ref(seed, d));
            }
        }
    }
}
