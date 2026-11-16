// SPDX-License-Identifier: GPL-2.0-only

//! Cyclic redundancy check helpers.
//!
//! Rust counterparts of the table-driven CRCs in `lib/crc/`. None of them is
//! a wrapper: the tables are generated from the C sources, so the C functions
//! no longer have to exist for Rust callers.

#[cfg(CONFIG_CRC_T10DIF)]
pub mod crc_t10dif;
#[cfg(CONFIG_CRC_T10DIF)]
pub(crate) mod crc_t10diftable;

#[cfg(CONFIG_RUST_CRC_KUNIT_TEST)]
#[macros::kunit_tests(rust_kernel_crc)]
mod tests {
    use super::*;

    #[test]
    fn crc_t10dif_check() {
        // CRC-16/T10-DIF check value for "123456789", seeded with 0.
        assert_eq!(crc_t10dif::crc_t10dif_update(0, b"123456789"), 0xd0db);
        assert_eq!(crc_t10dif::crc_t10dif_update(0, b""), 0);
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
                assert_eq!(
                    crc_t10dif::crc_t10dif_update(seed, d),
                    crc_t10dif_ref(seed, d)
                );
            }
        }
    }
}
