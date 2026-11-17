// SPDX-License-Identifier: GPL-2.0-only

//! CRC-T10DIF (Data Integrity Field) (poly `0x8bb7`, non-reflected).
//!
//! Counterpart of C's `crc_t10dif_update()` in `lib/crc/crc-t10dif-main.c`.

use crate::crc::crc_t10diftable::CRC_T10DIF_TABLE;

/// Returns the updated CRC-T10DIF over `buffer` seeded with `crc`.
///
/// Counterpart of C's `crc_t10dif_update()` in `lib/crc/crc-t10dif-main.c`.
///
/// # Examples
///
/// ```
/// assert_eq!(kernel::crc::crc_t10dif::crc_t10dif_update(0, b"123456789"), 0xd0db);
/// ```
#[inline]
pub fn crc_t10dif_update(mut crc: u16, buffer: &[u8]) -> u16 {
    // C: `crc = (crc << 8) ^ t10_dif_crc_table[(crc >> 8) ^ *p++]`.
    for &c in buffer {
        crc = (crc << 8) ^ CRC_T10DIF_TABLE[((crc >> 8) ^ u16::from(c)) as usize];
    }
    crc
}

/// crc_t10dif_update(), C ABI entry point.
///
/// # Safety
///
/// `p` must be valid for `len` bytes when `len` is non-zero. A `len` of
/// zero short-circuits before any dereference, matching the C function's
/// `while (len--)`.
#[no_mangle]
pub unsafe extern "C" fn crc_t10dif_update_rs(crc: u16, p: *const u8, len: usize) -> u16 {
    if len == 0 {
        return crc;
    }
    // SAFETY: `len > 0`, so the caller handed in a buffer of at least `len`
    // bytes at `p` per the C ABI.
    let p = unsafe { core::slice::from_raw_parts(p, len) };
    crc_t10dif_update(crc, p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_t10dif_check() {
        // CRC-16/T10-DIF check value for "123456789", seeded with 0.
        assert_eq!(crc_t10dif_update(0, b"123456789"), 0xd0db);
        assert_eq!(crc_t10dif_update(0, b""), 0);
    }

    #[test]
    fn crc_t10dif_matches_bitwise_reference() {
        // Mirrors the bit-at-a-time MSB-first CRC-T10-DIF reference for poly
        // 0x8bb7.
        fn crc_t10dif_ref(mut crc: u16, p: &[u8]) -> u16 {
            for &byte in p {
                crc ^= u16::from(byte) << 8;
                for _ in 0..8 {
                    crc = (crc << 1) ^ if crc & 0x8000 != 0 { 0x8bb7 } else { 0 };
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
                assert_eq!(crc_t10dif_update(seed, d), crc_t10dif_ref(seed, d));
            }
        }
    }
}
