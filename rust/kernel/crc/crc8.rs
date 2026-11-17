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

/// crc8(), C ABI entry point.
///
/// # Safety
///
/// `pdata` must be valid for `nbytes` bytes when `nbytes` is non-zero, and
/// `table` must point to 256 entries when `nbytes` is non-zero. A `nbytes` of
/// zero returns `crc` without dereferencing either pointer, matching the C
/// function's `while (nbytes--)`.
#[no_mangle]
pub unsafe extern "C" fn crc8_rs(table: *const u8, pdata: *const u8, nbytes: usize, crc: u8) -> u8 {
    if nbytes == 0 {
        return crc;
    }
    // SAFETY: `nbytes > 0`, so the caller handed in a buffer of at least
    // `nbytes` bytes at `pdata` per the C ABI.
    let data = unsafe { core::slice::from_raw_parts(pdata, nbytes) };
    // SAFETY: `table` must point to CRC8_TABLE_SIZE (256) entries per the C
    // ABI, dereferenced for every input byte.
    let table = unsafe { core::slice::from_raw_parts(table, 256) };
    crc8(table, data, crc)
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

    #[test]
    fn crc8_matches_bitwise_reference() {
        // Mirrors the msb-first CRC-8 bit-at-a-time reference for poly 0x07.
        fn crc8_ref(mut crc: u8, data: &[u8], poly: u8) -> u8 {
            for &byte in data {
                crc ^= byte;
                for _ in 0..8 {
                    crc = (crc << 1) ^ if crc & 0x80 != 0 { poly } else { 0 };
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
        let seeds = [0u8, 1, 0xff, 0x5a, 0xa5];
        for &d in data {
            for &seed in &seeds {
                assert_eq!(crc8(&CRC8_TABLE, d, seed), crc8_ref(seed, d, 0x07));
            }
        }
    }
}
