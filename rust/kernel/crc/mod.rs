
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

