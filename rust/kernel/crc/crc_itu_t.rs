// SPDX-License-Identifier: GPL-2.0-only

//! CRC-ITU-T (V.41) (poly `0x1021`, non-reflected).
//!
//! Counterpart of C's `crc_itu_t()` in `lib/crc/crc-itu-t.c`.

use crate::crc::crc_itu_ttable::CRC_ITU_T_TABLE;

/// Returns the updated CRC-ITU-T over `buffer` seeded with `crc`.
///
/// Counterpart of C's `crc_itu_t()` in `lib/crc/crc-itu-t.c`.
///
/// # Examples
///
/// ```
/// assert_eq!(kernel::crc::crc_itu_t::crc_itu_t(0, b"123456789"), 0x31c3);
/// ```
#[inline]
pub fn crc_itu_t(mut crc: u16, buffer: &[u8]) -> u16 {
    // C: `crc = (crc << 8) ^ crc_itu_t_table[((crc >> 8) ^ *buffer++) & 0xff]`.
    for &c in buffer {
        crc = (crc << 8) ^ CRC_ITU_T_TABLE[(((crc >> 8) ^ c as u16) & 0xff) as usize];
    }
    crc
}

/// crc_itu_t(), C ABI entry point.
///
/// # Safety
///
/// `buffer` must be valid for `len` bytes when `len` is non-zero. A `len` of
/// zero short-circuits before any dereference, matching the C function's
/// `while (len--)`.
#[no_mangle]
pub unsafe extern "C" fn crc_itu_t_rs(crc: u16, buffer: *const u8, len: usize) -> u16 {
    if len == 0 {
        return crc;
    }
    // SAFETY: `len > 0`, so the caller handed in a buffer of at least `len`
    // bytes at `buffer` per the C ABI.
    let buffer = unsafe { core::slice::from_raw_parts(buffer, len) };
    crc_itu_t(crc, buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_itu_t_check() {
        // CRC-16/XMODEM check value for "123456789", seeded with 0x0000.
        assert_eq!(crc_itu_t(0x0000, b"123456789"), 0x31c3);
        // CRC-16/CCITT-FALSE check value for "123456789", seeded with 0xffff.
        assert_eq!(crc_itu_t(0xffff, b"123456789"), 0x29b1);
        assert_eq!(crc_itu_t(0xffff, b""), 0xffff);
        assert_eq!(crc_itu_t(0x0000, b""), 0x0000);
    }

    #[test]
    fn crc_itu_t_matches_bitwise_reference() {
        // Mirrors the bit-at-a-time MSB-first CRC-ITU-T reference for poly
        // 0x1021.
        fn crc_itu_t_ref(mut crc: u16, p: &[u8]) -> u16 {
            for &byte in p {
                crc ^= u16::from(byte) << 8;
                for _ in 0..8 {
                    crc = (crc << 1) ^ if crc & 0x8000 != 0 { 0x1021 } else { 0 };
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
                assert_eq!(crc_itu_t(seed, d), crc_itu_t_ref(seed, d));
            }
        }
    }
}
