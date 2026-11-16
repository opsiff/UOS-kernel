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
}
