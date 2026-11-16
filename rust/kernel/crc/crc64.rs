// SPDX-License-Identifier: GPL-2.0-only

//! CRC64 (ECMA-182) and CRC64-NVMe computation.
//!
//! Counterparts of C's `crc64_be()` and `crc64_nvme()` in
//! `lib/crc/crc64-main.c`, declared in `include/linux/crc64.h`.

use crate::crc::crc64table::{CRC64_NVME_TABLE, CRC64_TABLE};

/// Returns the updated big-endian ECMA-182 CRC64 over `buffer` seeded with `crc`.
///
/// Counterpart of C's `crc64_be()` in `lib/crc/crc64-main.c`.
///
/// # Examples
///
/// ```
/// assert_eq!(kernel::crc::crc64::crc64_be(0, b"123456789"), 0x6c40_df5f_0b49_7347);
/// ```
#[inline]
pub fn crc64_be(mut crc: u64, buffer: &[u8]) -> u64 {
    // C: `crc = (crc << 8) ^ crc64table[(crc >> 56) ^ *p++]`.
    for &c in buffer {
        crc = (crc << 8) ^ CRC64_TABLE[((crc >> 56) ^ u64::from(c)) as usize];
    }
    crc
}

/// Returns the updated CRC64-NVMe over `buffer` seeded with `crc`.
///
/// Counterpart of C's `crc64_nvme()` in `lib/crc/crc64-main.c`. C inverts
/// the seed before the reflected computation and inverts the result again
/// afterwards (`~crc64_nvme_arch(~crc, p, len)`).
///
/// # Examples
///
/// ```
/// assert_eq!(kernel::crc::crc64::crc64_nvme(0, b"123456789"), 0xae8b_1486_0a79_9888);
/// ```
#[inline]
pub fn crc64_nvme(mut crc: u64, buffer: &[u8]) -> u64 {
    // C: `crc = (crc >> 8) ^ crc64nvmetable[(crc & 0xff) ^ *p++]`, wrapped in `~`.
    crc = !crc;
    for &c in buffer {
        crc = (crc >> 8) ^ CRC64_NVME_TABLE[((crc & 0xff) ^ u64::from(c)) as usize];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc64_be_check() {
        // CRC-64/ECMA-182 check value for "123456789".
        assert_eq!(crc64_be(0, b"123456789"), 0x6c40_df5f_0b49_7347);
        assert_eq!(crc64_be(0, b""), 0);
    }

    #[test]
    fn crc64_nvme_check() {
        // CRC64-NVMe of "123456789" seeded with 0, from the bit oracle.
        assert_eq!(crc64_nvme(0, b"123456789"), 0xae8b_1486_0a79_9888);
        assert_eq!(crc64_nvme(0, b""), 0);
    }
}
