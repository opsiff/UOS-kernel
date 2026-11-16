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
}
