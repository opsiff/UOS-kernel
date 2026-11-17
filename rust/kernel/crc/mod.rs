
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

#[cfg(CONFIG_RUST_CRC_KUNIT_TEST)]
#[macros::kunit_tests(rust_kernel_crc)]
mod tests {
    use super::*;

#[test]
        fn crc4_check() {
            assert_eq!(crc4::crc4(0, 0x123, 12), 0x3);
            assert_eq!(crc4::crc4(0, 1, 1), 0x7);
            assert_eq!(crc4::crc4(0, 0, 0), 0x0);
        }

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
}

