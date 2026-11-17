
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

#[cfg(CONFIG_RUST_CRC_KUNIT_TEST)]
#[macros::kunit_tests(rust_kernel_crc)]
mod tests {
    use super::*;

#[test]
        fn crc64_be_check() {
            // CRC-64/ECMA-182 check value for "123456789", seeded with 0.
            assert_eq!(crc64::crc64_be(0, b"123456789"), 0x6c40_df5f_0b49_7347);
            assert_eq!(crc64::crc64_be(0, b""), 0);
        }

#[test]
        fn crc64_nvme_check() {
            // CRC64-NVMe of "123456789" seeded with 0, from the bit oracle.
            assert_eq!(crc64::crc64_nvme(0, b"123456789"), 0xae8b_1486_0a79_9888);
            assert_eq!(crc64::crc64_nvme(0, b""), 0);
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
                    assert_eq!(crc64::crc64_be(seed, d), crc64_be_ref(seed, d));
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
                    assert_eq!(crc64::crc64_nvme(seed, d), crc64_nvme_ref(seed, d));
                }
            }
        }
}

