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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_t10dif_check() {
        // CRC-16/T10-DIF check value for "123456789", seeded with 0.
        assert_eq!(crc_t10dif_update(0, b"123456789"), 0xd0db);
        assert_eq!(crc_t10dif_update(0, b""), 0);
    }
}
