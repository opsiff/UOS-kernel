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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc4_check() {
        assert_eq!(crc4(0, 0x123, 12), 0x3);
        assert_eq!(crc4(0, 1, 1), 0x7);
        assert_eq!(crc4(0, 0, 0), 0x0);
    }
}
