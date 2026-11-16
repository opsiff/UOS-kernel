// SPDX-License-Identifier: GPL-2.0-only

//! Cyclic redundancy check helpers.
//!
//! Rust counterparts of the table-driven CRCs in `lib/crc/`. None of them is
//! a wrapper: the tables are generated from the C sources, so the C functions
//! no longer have to exist for Rust callers.

#[cfg(CONFIG_CRC_ITU_T)]
pub mod crc_itu_t;
#[cfg(CONFIG_CRC_ITU_T)]
pub(crate) mod crc_itu_ttable;

#[cfg(CONFIG_RUST_CRC_KUNIT_TEST)]
#[macros::kunit_tests(rust_kernel_crc)]
mod tests {
    use super::*;

    #[test]
    fn crc_itu_t_check() {
        // CRC-16/XMODEM check value for "123456789", seeded with 0x0000.
        assert_eq!(crc_itu_t::crc_itu_t(0x0000, b"123456789"), 0x31c3);
        // CRC-16/CCITT-FALSE check value for "123456789", seeded with 0xffff.
        assert_eq!(crc_itu_t::crc_itu_t(0xffff, b"123456789"), 0x29b1);
        assert_eq!(crc_itu_t::crc_itu_t(0xffff, b""), 0xffff);
        assert_eq!(crc_itu_t::crc_itu_t(0x0000, b""), 0x0000);
    }

    #[test]
    fn crc_itu_t_matches_bitwise_reference() {
        // Mirrors the bit-at-a-time MSB-first CRC-ITU-T reference for poly
        // 0x1021.
        fn crc_itu_t_ref(mut crc: u16, p: &[u8]) -> u16 {
            for &byte in p {
                crc ^= u16::from(byte) << 8;
                for _ in 0..8 {
                    crc = (crc << 1) ^ if crc & 0x8000 != 0 { 0x1021 } else { 0 };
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
                assert_eq!(crc_itu_t::crc_itu_t(seed, d), crc_itu_t_ref(seed, d));
            }
        }
    }
}
