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
}
