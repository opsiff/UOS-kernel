// SPDX-License-Identifier: GPL-2.0-only

//! Cyclic redundancy check helpers.
//!
//! Rust counterparts of the table-driven CRCs in `lib/crc/`. None of them is
//! a wrapper: the tables are generated from the C sources, so the C functions
//! no longer have to exist for Rust callers.

#[cfg(CONFIG_CRC16)]
pub mod crc16;
#[cfg(CONFIG_CRC16)]
pub(crate) mod crc16table;

#[cfg(CONFIG_RUST_CRC_KUNIT_TEST)]
#[macros::kunit_tests(rust_kernel_crc)]
mod tests {
    use super::*;

    #[test]
    fn crc16_check() {
        // CRC-16/ARC check value for "123456789".
        assert_eq!(crc16::crc16(0, b"123456789"), 0xBB3D);
        assert_eq!(crc16::crc16(0, b""), 0x0000);
        assert_eq!(crc16::crc16(0, b"A"), 0x30C0);
    }

    #[test]
    fn crc16_matches_bitwise_reference() {
        // Mirrors crc_ref() in lib/crc/tests/crc_kunit.c for the crc16
        // variant: 16 bits, little-endian, poly 0xa001.
        fn crc16_ref(mut crc: u16, p: &[u8]) -> u16 {
            for &byte in p {
                for j in 0..8 {
                    crc ^= u16::from((byte >> j) & 1);
                    crc = (crc >> 1) ^ if crc & 1 != 0 { 0xa001 } else { 0 };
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
                assert_eq!(crc16::crc16(seed, d), crc16_ref(seed, d));
            }
        }
    }
}
