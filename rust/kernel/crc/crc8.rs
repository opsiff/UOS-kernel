// SPDX-License-Identifier: GPL-2.0-only

//! CRC-8 (table-driven).
//!
//! Counterpart of C's `crc8()` in `lib/crc/crc8.c`. The table is produced by
//! the caller (C's `crc8_populate_msb()` / `crc8_populate_lsb()`), so this
//! stays table-agnostic, exactly like the C function.

/// Returns the updated CRC-8 over `data` using `table`.
///
/// `table` must have 256 entries. Counterpart of C's
/// `crc8(table, pdata, nbytes, crc)` in `lib/crc/crc8.c`.
#[inline]
pub fn crc8(table: &[u8], data: &[u8], crc: u8) -> u8 {
    let mut crc = crc;
    for &b in data {
        // C: `crc = table[(crc ^ *pdata++) & 0xff]`.
        crc = table[((crc ^ b) & 0xff) as usize];
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crc::crc8table::CRC8_TABLE;

    #[test]
    fn crc8_check() {
        // CRC-8 (poly 0x07) check value for "123456789".
        assert_eq!(crc8(&CRC8_TABLE, b"123456789", 0), 0xf4);
        assert_eq!(crc8(&CRC8_TABLE, b"", 0), 0x00);
    }
}
