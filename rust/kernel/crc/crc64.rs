// SPDX-License-Identifier: GPL-2.0-only

//! CRC64 (ECMA-182) and CRC64-NVMe computation.
//!
//! Counterparts of C's `crc64_be()` and `crc64_nvme()` in
//! `lib/crc/crc64-main.c`, declared in `include/linux/crc64.h`.

use core::ffi::c_void;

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

/// crc64_be(), C ABI entry point.
///
/// # Safety
///
/// `p` must be valid for `len` bytes when `len` is non-zero. A `len` of
/// zero short-circuits before any dereference, matching the C function's
/// `while (len--)`.
#[no_mangle]
pub unsafe extern "C" fn crc64_be_rs(crc: u64, p: *const c_void, len: usize) -> u64 {
    if len == 0 {
        return crc;
    }
    // SAFETY: `len > 0`, so the caller handed in a buffer of at least `len`
    // bytes at `p` per the C ABI.
    let p = unsafe { core::slice::from_raw_parts(p.cast::<u8>(), len) };
    crc64_be(crc, p)
}

/// crc64_nvme(), C ABI entry point.
///
/// # Safety
///
/// `p` must be valid for `len` bytes when `len` is non-zero. A `len` of
/// zero short-circuits before any dereference, matching the C function's
/// `while (len--)`.
#[no_mangle]
pub unsafe extern "C" fn crc64_nvme_rs(crc: u64, p: *const c_void, len: usize) -> u64 {
    if len == 0 {
        return crc;
    }
    // SAFETY: `len > 0`, so the caller handed in a buffer of at least `len`
    // bytes at `p` per the C ABI.
    let p = unsafe { core::slice::from_raw_parts(p.cast::<u8>(), len) };
    crc64_nvme(crc, p)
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

    #[test]
    fn crc64_be_matches_bitwise_reference() {
        // Mirrors the bit-at-a-time MSB-first ECMA-182 reference for poly
        // 0x42f0e1eba9ea3693.
        fn crc64_be_ref(mut crc: u64, p: &[u8]) -> u64 {
            for &byte in p {
                for j in 0..8 {
                    crc ^= u64::from((byte >> (7 - j)) & 1) << 63;
                    crc = (crc << 1)
                        ^ if crc & (1u64 << 63) != 0 {
                            0x42f0_e1eb_a9ea_3693
                        } else {
                            0
                        };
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
        let seeds = [0u64, 1, !0, 0x1234_5678_9abc_def0, 0xdead_beef];
        for &d in data {
            for &seed in &seeds {
                assert_eq!(crc64_be(seed, d), crc64_be_ref(seed, d));
            }
        }
    }

    #[test]
    fn crc64_nvme_matches_bitwise_reference() {
        // Mirrors the bit-at-a-time LSB-first NVMe reference for poly
        // 0x9a6c9329ac4bc9b5, with the seed and result inversion.
        fn crc64_nvme_ref(mut crc: u64, p: &[u8]) -> u64 {
            crc = !crc;
            for &byte in p {
                for j in 0..8 {
                    crc ^= u64::from((byte >> j) & 1);
                    crc = (crc >> 1)
                        ^ if crc & 1 != 0 {
                            0x9a6c_9329_ac4b_c9b5
                        } else {
                            0
                        };
                }
            }
            !crc
        }

        let data: &[&[u8]] = &[
            b"",
            b"a",
            b"123456789",
            b"The quick brown fox jumps over the lazy dog",
            &[0xff, 0x00, 0x55, 0xaa, 0x01, 0xfe],
        ];
        let seeds = [0u64, 1, !0, 0x1234_5678_9abc_def0, 0xdead_beef];
        for &d in data {
            for &seed in &seeds {
                assert_eq!(crc64_nvme(seed, d), crc64_nvme_ref(seed, d));
            }
        }
    }
}
