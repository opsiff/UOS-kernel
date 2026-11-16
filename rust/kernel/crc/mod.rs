// SPDX-License-Identifier: GPL-2.0-only

//! Cyclic redundancy check helpers.
//!
//! Rust counterparts of the table-driven CRCs in `lib/crc/`. The canonical
//! table is generated from the C source; crc8() stays table-agnostic exactly
//! like its C counterpart.

#[cfg(CONFIG_CRC8)]
pub mod crc8;
#[cfg(CONFIG_CRC8)]
pub(crate) mod crc8table;

#[cfg(CONFIG_RUST_CRC_KUNIT_TEST)]
#[macros::kunit_tests(rust_kernel_crc)]
mod tests {
    use super::*;

    #[test]
    fn crc8_check() {
        // CRC-8 (poly 0x07) check value for "123456789".
        assert_eq!(crc8::crc8(&crc8table::CRC8_TABLE, b"123456789", 0), 0xf4);
        assert_eq!(crc8::crc8(&crc8table::CRC8_TABLE, b"", 0), 0x00);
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
                assert_eq!(
                    crc8::crc8(&crc8table::CRC8_TABLE, d, seed),
                    crc8_ref(seed, d, 0x07)
                );
            }
        }
    }
}
