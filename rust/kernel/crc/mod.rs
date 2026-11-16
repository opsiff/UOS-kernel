// SPDX-License-Identifier: GPL-2.0-only

//! Cyclic redundancy check helpers.
//!
//! Rust counterparts of the table-driven CRCs in `lib/crc/`. None of them is
//! a wrapper: the tables are generated from the C sources, so the C functions
//! no longer have to exist for Rust callers.

#[cfg(CONFIG_CRC_CCITT)]
pub mod crc_ccitt;
#[cfg(CONFIG_CRC_CCITT)]
pub(crate) mod crc_ccitttable;

#[cfg(CONFIG_RUST_CRC_KUNIT_TEST)]
#[macros::kunit_tests(rust_kernel_crc)]
mod tests {
    use super::*;

    #[test]
    fn crc_ccitt_check() {
        // CRC-CCITT (X.25) check value for "123456789", seeded with 0xffff.
        assert_eq!(crc_ccitt::crc_ccitt(0xffff, b"123456789"), 0x6f91);
        // CRC-16/KERMIT check value for "123456789", seeded with 0x0000.
        assert_eq!(crc_ccitt::crc_ccitt(0x0000, b"123456789"), 0x2189);
        assert_eq!(crc_ccitt::crc_ccitt(0xffff, b""), 0xffff);
        assert_eq!(crc_ccitt::crc_ccitt(0x0000, b""), 0x0000);
    }

    #[test]
    fn crc_ccitt_matches_bitwise_reference() {
        // Mirrors the bit-at-a-time reflected CRC-CCITT reference for poly
        // 0x8408 (the reflected form of 0x1021).
        fn crc_ccitt_ref(mut crc: u16, p: &[u8]) -> u16 {
            for &byte in p {
                for j in 0..8 {
                    crc ^= u16::from((byte >> j) & 1);
                    crc = (crc >> 1) ^ if crc & 1 != 0 { 0x8408 } else { 0 };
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
                assert_eq!(crc_ccitt::crc_ccitt(seed, d), crc_ccitt_ref(seed, d));
            }
        }
    }
}
