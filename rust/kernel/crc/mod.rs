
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

#[cfg(CONFIG_RUST_CRC_KUNIT_TEST)]
#[macros::kunit_tests(rust_kernel_crc)]
mod tests {
    use super::*;

#[test]
        fn crc7_be_check() {
            // CRC-7/MMC (poly 0x09) check value for "123456789", left-aligned.
            assert_eq!(crc7::crc7_be(0, b"123456789"), 0xea);
            assert_eq!(crc7::crc7_be(0, b""), 0x00);
            // SD CMD0 left-aligned CRC-7.
            assert_eq!(crc7::crc7_be(0, &[0x40, 0x00, 0x00, 0x00, 0x00]), 0x94);
        }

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
}

