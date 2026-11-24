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
#[cfg(CONFIG_CRC8)]
pub mod crc8;
#[cfg(CONFIG_CRC8)]
pub(crate) mod crc8table;
#[cfg(CONFIG_CRC7)]
pub mod crc7;
#[cfg(CONFIG_CRC7)]
pub(crate) mod crc7table;
#[cfg(CONFIG_CRC4)]
pub mod crc4;
#[cfg(CONFIG_CRC4)]
pub(crate) mod crc4table;
#[cfg(CONFIG_CRC_CCITT)]
pub mod crc_ccitt;
#[cfg(CONFIG_CRC_CCITT)]
pub(crate) mod crc_ccitttable;
#[cfg(CONFIG_CRC_ITU_T)]
pub mod crc_itu_t;
#[cfg(CONFIG_CRC_ITU_T)]
pub(crate) mod crc_itu_ttable;
#[cfg(CONFIG_CRC64)]
pub mod crc64;
#[cfg(CONFIG_CRC64)]
pub(crate) mod crc64table;
#[cfg(CONFIG_CRC_T10DIF)]
pub mod crc_t10dif;
#[cfg(CONFIG_CRC_T10DIF)]
pub(crate) mod crc_t10diftable;

#[cfg(CONFIG_RUST_CRC_KUNIT_TEST)]
#[macros::kunit_tests(rust_kernel_crc)]
mod tests {
    use super::*;

    #[cfg(CONFIG_CRC16)]
    #[test]
    fn crc16_check() {
        // CRC-16/ARC check value for "123456789".
        assert_eq!(crc16::crc16(0, b"123456789"), 0xBB3D);
        assert_eq!(crc16::crc16(0, b""), 0x0000);
        assert_eq!(crc16::crc16(0, b"A"), 0x30C0);
    }

    #[cfg(CONFIG_CRC16)]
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

    #[cfg(CONFIG_CRC8)]
    #[test]
    fn crc8_check() {
        // CRC-8 (poly 0x07) check value for "123456789".
        assert_eq!(crc8::crc8(&crc8table::CRC8_TABLE, b"123456789", 0), 0xf4);
        assert_eq!(crc8::crc8(&crc8table::CRC8_TABLE, b"", 0), 0x00);
    }

    #[cfg(CONFIG_CRC8)]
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

    #[cfg(CONFIG_CRC7)]
    #[test]
    fn crc7_be_check() {
        // CRC-7/MMC (poly 0x09) check value for "123456789", left-aligned.
        assert_eq!(crc7::crc7_be(0, b"123456789"), 0xea);
        assert_eq!(crc7::crc7_be(0, b""), 0x00);
        // SD CMD0 left-aligned CRC-7.
        assert_eq!(crc7::crc7_be(0, &[0x40, 0x00, 0x00, 0x00, 0x00]), 0x94);
    }

    #[cfg(CONFIG_CRC7)]
    #[test]
    fn crc7_be_matches_bitwise_reference() {
        // Mirrors crc_ref() in lib/crc/tests/crc_kunit.c for the crc7
        // variant: 7 bits, big-endian, poly 0x09. crc7_be() left-aligns the
        // 7-bit CRC, so the reference computes right-aligned and the two are
        // bridged by <<1 / >>1.
        fn crc7_be_ref(mut crc: u8, p: &[u8]) -> u8 {
            for &byte in p {
                for j in 0..8 {
                    crc ^= ((byte >> (7 - j)) & 1) << 6;
                    if crc & 0x40 != 0 {
                        crc = ((crc << 1) ^ 0x09) & 0x7f;
                    } else {
                        crc <<= 1;
                    }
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
        let seeds = [0u8, 1, 0x7f, 0x2a, 0x55];
        for &d in data {
            for &seed in &seeds {
                assert_eq!(crc7::crc7_be(seed << 1, d) >> 1, crc7_be_ref(seed, d));
            }
        }
    }

    #[cfg(CONFIG_CRC4)]
    #[test]
    fn crc4_check() {
        assert_eq!(crc4::crc4(0, 0x123, 12), 0x3);
        assert_eq!(crc4::crc4(0, 1, 1), 0x7);
        assert_eq!(crc4::crc4(0, 0, 0), 0x0);
    }

    #[cfg(CONFIG_CRC4)]
    #[test]
    fn crc4_matches_bitwise_reference() {
        // Mirrors the msb-first CRC-4 bit-at-a-time reference for poly
        // 0b10111 (register feedback 0x07).
        fn crc4_ref(c: u8, x: u64, bits: i32) -> u8 {
            let mut crc = c & 0x0f;
            let x = x & ((1u64 << bits) - 1);
            let n = (bits + 3) & !3;
            for i in (0..n).rev() {
                let bit = ((x >> i) & 1) as u8;
                crc ^= bit << 3;
                let top = (crc >> 3) & 1;
                crc = (crc << 1) & 0x0f;
                if top != 0 {
                    crc ^= 0x07;
                }
            }
            crc
        }

        let inputs: &[(u64, i32)] = &[
            (0, 0),
            (1, 1),
            (0x123, 12),
            (0xffff_ffff, 32),
            (0xdead_beef, 32),
            (0x5555_5555, 28),
        ];
        let seeds = [0u8, 1, 0xf, 0x5, 0xa];
        for &(x, bits) in inputs {
            for &seed in &seeds {
                assert_eq!(crc4::crc4(seed, x, bits), crc4_ref(seed, x, bits));
            }
        }
    }

    #[cfg(CONFIG_CRC_CCITT)]
    #[test]
    fn crc_ccitt_check() {
        // CRC-CCITT (X.25) check value for "123456789", seeded with 0xffff.
        assert_eq!(crc_ccitt::crc_ccitt(0xffff, b"123456789"), 0x6f91);
        // CRC-16/KERMIT check value for "123456789", seeded with 0x0000.
        assert_eq!(crc_ccitt::crc_ccitt(0x0000, b"123456789"), 0x2189);
        assert_eq!(crc_ccitt::crc_ccitt(0xffff, b""), 0xffff);
        assert_eq!(crc_ccitt::crc_ccitt(0x0000, b""), 0x0000);
    }

    #[cfg(CONFIG_CRC_CCITT)]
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

    #[cfg(CONFIG_CRC_ITU_T)]
    #[test]
    fn crc_itu_t_check() {
        // CRC-16/XMODEM check value for "123456789", seeded with 0x0000.
        assert_eq!(crc_itu_t::crc_itu_t(0x0000, b"123456789"), 0x31c3);
        // CRC-16/CCITT-FALSE check value for "123456789", seeded with 0xffff.
        assert_eq!(crc_itu_t::crc_itu_t(0xffff, b"123456789"), 0x29b1);
        assert_eq!(crc_itu_t::crc_itu_t(0xffff, b""), 0xffff);
        assert_eq!(crc_itu_t::crc_itu_t(0x0000, b""), 0x0000);
    }

    #[cfg(CONFIG_CRC_ITU_T)]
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

    #[cfg(CONFIG_CRC64)]
    #[test]
    fn crc64_be_check() {
        // CRC-64/ECMA-182 check value for "123456789", seeded with 0.
        assert_eq!(crc64::crc64_be(0, b"123456789"), 0x6c40_df5f_0b49_7347);
        assert_eq!(crc64::crc64_be(0, b""), 0);
    }

    #[cfg(CONFIG_CRC64)]
    #[test]
    fn crc64_nvme_check() {
        // CRC64-NVMe of "123456789" seeded with 0, from the bit oracle.
        assert_eq!(crc64::crc64_nvme(0, b"123456789"), 0xae8b_1486_0a79_9888);
        assert_eq!(crc64::crc64_nvme(0, b""), 0);
    }

    #[cfg(CONFIG_CRC64)]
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
                assert_eq!(crc64::crc64_be(seed, d), crc64_be_ref(seed, d));
            }
        }
    }

    #[cfg(CONFIG_CRC64)]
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
                assert_eq!(crc64::crc64_nvme(seed, d), crc64_nvme_ref(seed, d));
            }
        }
    }

    #[cfg(CONFIG_CRC_T10DIF)]
    #[test]
    fn crc_t10dif_check() {
        // CRC-16/T10-DIF check value for "123456789", seeded with 0.
        assert_eq!(crc_t10dif::crc_t10dif_update(0, b"123456789"), 0xd0db);
        assert_eq!(crc_t10dif::crc_t10dif_update(0, b""), 0);
    }

    #[cfg(CONFIG_CRC_T10DIF)]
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
