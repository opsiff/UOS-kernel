// SPDX-License-Identifier: GPL-2.0-only

//! Bit ordering reversal helpers.
//!
//! Counterparts of C's `bitrev8()` / `bitrev16()` / `bitrev32()` in
//! `include/linux/bitrev.h`, whose generic fallbacks index the
//! `byte_rev_table` of `lib/bitrev.c` through the inlines in
//! `include/asm-generic/bitops/__bitrev.h`.
//!
//! The table itself is generated from `lib/bitrev.c` into
//! `crate::algo::bitrevtable::byte_rev_table`, which is also the symbol the
//! C inlines keep indexing with `CONFIG_RUST=y`.
//!
//! # Removal path
//!
//! `lib/bitrev.c` stays as the `CONFIG_RUST=n` fallback and the
//! `EXPORT_SYMBOL_GPL` carrier. With `CONFIG_RUST=y` the C object is
//! excluded from the build (lib/Makefile two-state wiring) and Rust's
//! automatic export publishes `byte_rev_table` GPL-only, the same license
//! the C file used, so the exported ABI is unchanged.

use crate::algo::bitrevtable::byte_rev_table;

/// Returns the bit-reversed `byte`.
///
/// Counterpart of the C `generic___bitrev8()` in
/// `include/asm-generic/bitops/__bitrev.h`: a table lookup.
#[inline]
pub fn bitrev8(byte: u8) -> u8 {
    byte_rev_table[byte as usize]
}

/// Returns the bit-reversed `x`.
///
/// Counterpart of the C `generic___bitrev16()`: reverses the low byte into
/// the high position and the high byte into the low position.
#[inline]
pub fn bitrev16(x: u16) -> u16 {
    (u16::from(bitrev8((x & 0xff) as u8)) << 8) | u16::from(bitrev8((x >> 8) as u8))
}

/// Returns the bit-reversed `x`.
///
/// Counterpart of the C `generic___bitrev32()`: reverses each half through
/// `bitrev16()` and swaps their positions.
#[inline]
pub fn bitrev32(x: u32) -> u32 {
    (u32::from(bitrev16((x & 0xffff) as u16)) << 16) | u32::from(bitrev16((x >> 16) as u16))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bit-at-a-time reversal, independent of the table (L9 oracle).
    fn bitrev_ref8(x: u8) -> u8 {
        let mut r = 0u8;
        for i in 0..8 {
            r = (r << 1) | ((x >> i) & 1);
        }
        r
    }

    fn bitrev_ref16(x: u16) -> u16 {
        (u16::from(bitrev_ref8((x & 0xff) as u8)) << 8) | u16::from(bitrev_ref8((x >> 8) as u8))
    }

    fn bitrev_ref32(x: u32) -> u32 {
        (u32::from(bitrev_ref16((x & 0xffff) as u16)) << 16)
            | u32::from(bitrev_ref16((x >> 16) as u16))
    }

    #[test]
    fn bitrev8_full_domain() {
        for x in 0..=255u16 {
            assert_eq!(bitrev8(x as u8), bitrev_ref8(x as u8));
        }
    }

    #[test]
    fn bitrev16_full_domain() {
        for x in 0..=65535u32 {
            assert_eq!(bitrev16(x as u16), bitrev_ref16(x as u16));
        }
    }

    #[test]
    fn bitrev32_spot() {
        assert_eq!(bitrev32(0), 0);
        assert_eq!(bitrev32(0xffff_ffff), 0xffff_ffff);
        assert_eq!(bitrev32(1), 0x8000_0000);
        assert_eq!(bitrev32(0x8000_0000), 1);
        for x in [0xdead_beefu32, 0x1234_5678, 0x0100_2030, 0xffff_0000] {
            assert_eq!(bitrev32(x), bitrev_ref32(x));
        }
    }
}
