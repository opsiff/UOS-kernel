// SPDX-License-Identifier: GPL-2.0-only

//! CRC-4 (poly `0b10111`).
//!
//! Counterpart of C's `crc4()` in `lib/crc/crc4.c`.

use crate::crc::crc4table::CRC4_TAB;

/// Returns the CRC-4 of the low `bits` bits of `x` (left-aligned).
///
/// Counterpart of C's `crc4(c, x, bits)` in `lib/crc/crc4.c`. `c` is masked to
/// its low 4 bits (it must be a prior `crc4` result, always `< 16`). As in C,
/// the shift `1ull << bits` is defined only for `0 <= bits < 64`; callers pass
/// at most 32 (see `drivers/fsi/`).
///
/// # Examples
///
/// ```
/// assert_eq!(kernel::crc::crc4::crc4(0, 0x123, 12), 0x3);
/// ```
#[inline]
pub fn crc4(c: u8, x: u64, bits: i32) -> u8 {
    // C: the table index is `c ^ nibble`, which is in bounds only when `c < 16`.
    let mut c = c & 0x0f;
    let mut x = x;

    // C: `x &= (1ull << bits) - 1`.
    x &= (1u64 << bits) - 1;
    // C: `bits = (bits + 3) & ~0x3` (round up to a multiple of 4).
    let bits = (bits + 3) & !3;

    // C: `for (i = bits - 4; i >= 0; i -= 4)`.
    let mut i = bits - 4;
    while i >= 0 {
        c = CRC4_TAB[(c ^ ((x >> i) & 0xf) as u8) as usize];
        i -= 4;
    }

    c
}

/// crc4(), C ABI entry point.
///
/// No pointers cross the boundary: `c`, `x` and `bits` are passed by value, so
/// there is no buffer to validate or short-circuit.
///
/// # Safety
///
/// `bits` must be in `0..64`, matching C's `1ull << bits` in `lib/crc/crc4.c`.
#[no_mangle]
pub unsafe extern "C" fn crc4_rs(c: u8, x: u64, bits: i32) -> u8 {
    crc4(c, x, bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc4_check() {
        assert_eq!(crc4(0, 0x123, 12), 0x3);
        assert_eq!(crc4(0, 1, 1), 0x7);
        assert_eq!(crc4(0, 0, 0), 0x0);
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
                assert_eq!(crc4(seed, x, bits), crc4_ref(seed, x, bits));
            }
        }
    }
}
