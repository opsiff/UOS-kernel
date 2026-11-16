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
}
