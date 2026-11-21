// SPDX-License-Identifier: GPL-2.0

//! Internet checksum helpers.
//!
//! Rust counterpart of the generic C implementation in `lib/checksum.c`
//! (built when `CONFIG_GENERIC_CSUM=y`).

/// Counterpart of C's `csum_from32to16()` in `include/net/checksum.h`.
fn csum_from32to16(sum: u32) -> u16 {
    let s = sum.wrapping_add((sum >> 16) | (sum << 16));
    (s >> 16) as u16
}

/// Counterpart of C's static `from64to32()` in `lib/checksum.c`.
fn from64to32(x: u64) -> u32 {
    let x = (x & 0xffff_ffff) + (x >> 32);
    let x = (x & 0xffff_ffff) + (x >> 32);
    x as u32
}

/// Counterpart of C's static `do_csum()` in `lib/checksum.c`.
///
/// Returns the 32-bit one's complement checksum of `buff` folded to 16 bits.
/// The result is independent of the buffer's address alignment, matching the C
/// function's odd/2-aligned/4-aligned handling.
fn do_csum(buff: &[u8]) -> u32 {
    let mut len = buff.len();
    if len == 0 {
        return 0;
    }

    let base = buff.as_ptr() as usize;
    let mut i = 0usize;
    let mut result = 0u32;

    let odd = (base & 1) != 0;
    if odd {
        // C: result += *buff << 8 on little-endian, result = *buff otherwise.
        #[cfg(target_endian = "little")]
        {
            result = result.wrapping_add((buff[i] as u32) << 8);
        }
        #[cfg(target_endian = "big")]
        {
            result = buff[i] as u32;
        }
        len -= 1;
        i += 1;
    }

    if len >= 2 {
        if ((base + i) & 2) != 0 {
            result = result.wrapping_add(u16::from_ne_bytes([buff[i], buff[i + 1]]) as u32);
            len -= 2;
            i += 2;
        }
        if len >= 4 {
            let end = i + (len & !3);
            let mut carry = 0u32;
            while i < end {
                let w = u32::from_ne_bytes([buff[i], buff[i + 1], buff[i + 2], buff[i + 3]]);
                i += 4;
                result = result.wrapping_add(carry);
                result = result.wrapping_add(w);
                carry = u32::from(w > result);
            }
            result = result.wrapping_add(carry);
            result = (result & 0xffff) + (result >> 16);
        }
        if len & 2 != 0 {
            result = result.wrapping_add(u16::from_ne_bytes([buff[i], buff[i + 1]]) as u32);
            i += 2;
        }
    }

    if len & 1 != 0 {
        // C: result += *buff on little-endian, result += *buff << 8 otherwise.
        #[cfg(target_endian = "little")]
        {
            result = result.wrapping_add(buff[i] as u32);
        }
        #[cfg(target_endian = "big")]
        {
            result = result.wrapping_add((buff[i] as u32) << 8);
        }
    }

    let folded = csum_from32to16(result);
    let folded = if odd {
        ((folded >> 8) & 0xff) | ((folded & 0xff) << 8)
    } else {
        folded
    };
    folded as u32
}

/// Counterpart of C's `csum_partial()` in `lib/checksum.c`.
pub fn csum_partial(buff: &[u8], sum: u32) -> u32 {
    let result = do_csum(buff);
    let r = result.wrapping_add(sum);
    if sum > r {
        r.wrapping_add(1)
    } else {
        r
    }
}

/// Counterpart of C's `ip_compute_csum()` in `lib/checksum.c`.
pub fn ip_compute_csum(buff: &[u8]) -> u16 {
    (!do_csum(buff)) as u16
}

/// Counterpart of C's `csum_tcpudp_nofold()` in `lib/checksum.c`.
pub fn csum_tcpudp_nofold(saddr: u32, daddr: u32, len: u32, proto: u8, sum: u32) -> u32 {
    let mut s = sum as u64;
    s += saddr as u64;
    s += daddr as u64;
    // C: s += proto + len on big-endian, s += (proto + len) << 8 otherwise.
    #[cfg(target_endian = "little")]
    {
        s += ((proto as u32).wrapping_add(len) << 8) as u64;
    }
    #[cfg(target_endian = "big")]
    {
        s += (proto as u32).wrapping_add(len) as u64;
    }
    from64to32(s)
}

/// C ABI entry point for `csum_partial()` in `lib/checksum.c`.
///
/// # Safety
///
/// `buff` must be valid for `len` bytes when `len` is positive. A
/// non-positive `len` short-circuits before any dereference, matching the C
/// function's `if (len <= 0)` early-out.
#[no_mangle]
pub unsafe extern "C" fn csum_partial_rs(buff: *const u8, len: i32, wsum: u32) -> u32 {
    if len <= 0 {
        return csum_partial(&[], wsum);
    }
    // SAFETY: `len > 0`, so the caller hands in a buffer of at least `len`
    // bytes at `buff` per the C ABI.
    let buff = unsafe { core::slice::from_raw_parts(buff, len as usize) };
    csum_partial(buff, wsum)
}

/// C ABI entry point for `ip_compute_csum()` in `lib/checksum.c`.
///
/// # Safety
///
/// `buff` must be valid for `len` bytes when `len` is positive. A
/// non-positive `len` short-circuits before any dereference, matching the C
/// function's `if (len <= 0)` early-out.
#[no_mangle]
pub unsafe extern "C" fn ip_compute_csum_rs(buff: *const u8, len: i32) -> u16 {
    if len <= 0 {
        return ip_compute_csum(&[]);
    }
    // SAFETY: `len > 0`, so the caller hands in a buffer of at least `len`
    // bytes at `buff` per the C ABI.
    let buff = unsafe { core::slice::from_raw_parts(buff, len as usize) };
    ip_compute_csum(buff)
}

/// C ABI entry point for `csum_tcpudp_nofold()` in `lib/checksum.c`.
#[no_mangle]
pub extern "C" fn csum_tcpudp_nofold_rs(
    saddr: u32,
    daddr: u32,
    len: u32,
    proto: u8,
    sum: u32,
) -> u32 {
    csum_tcpudp_nofold(saddr, daddr, len, proto, sum)
}

#[cfg(CONFIG_RUST_CHECKSUM_KUNIT_TEST)]
#[macros::kunit_tests(rust_kernel_checksum)]
mod kunit_tests {
    use super::*;

    fn do_csum_ref(buff: &[u8]) -> u32 {
        // Independent RFC 1071 reference: sum the 16-bit big-endian words,
        // pad an odd trailing byte high, fold to 16 bits, then byte-swap on
        // little-endian to match do_csum()'s returned __wsum form.
        let mut sum = 0u32;
        let mut chunks = buff.chunks_exact(2);
        for w in &mut chunks {
            sum += u16::from_be_bytes([w[0], w[1]]) as u32;
        }
        if !chunks.remainder().is_empty() {
            sum += (chunks.remainder()[0] as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let sum = sum as u16;
        #[cfg(target_endian = "little")]
        let sum = sum.swap_bytes();
        sum as u32
    }

    #[test]
    fn do_csum_matches_reference() {
        let data: &[&[u8]] = &[
            b"",
            b"a",
            b"ab",
            b"abc",
            b"abcd",
            b"abcde",
            b"123456789",
            b"The quick brown fox jumps over the lazy dog",
            &[0xff, 0x00, 0x55, 0xaa, 0x01, 0xfe, 0x80],
        ];
        for d in data {
            assert_eq!(do_csum(d), do_csum_ref(d));
        }
    }

    #[test]
    fn ip_compute_csum_ipv4_header() {
        // RFC 1071 IPv4 header with the checksum field zeroed; its on-wire
        // checksum is 0xb861.
        let hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let expect = 0xb861u16;
        #[cfg(target_endian = "little")]
        let expect = expect.swap_bytes();
        assert_eq!(ip_compute_csum(&hdr), expect);
    }

    #[test]
    fn csum_partial_adds_with_carry() {
        #[cfg(target_endian = "little")]
        {
            assert_eq!(csum_partial(&[0x01, 0x02], 0xffff), 0x10200);
            assert_eq!(csum_partial(&[0x01, 0x02], 0xffff_ffff), 0x0201);
        }
        #[cfg(target_endian = "big")]
        {
            assert_eq!(csum_partial(&[0x01, 0x02], 0xffff), 0x10101);
            assert_eq!(csum_partial(&[0x01, 0x02], 0xffff_ffff), 0x0102);
        }
        assert_eq!(csum_partial(&[], 0xdead), 0xdead);
    }

    #[test]
    fn csum_tcpudp_nofold_pseudohdr() {
        let got = csum_tcpudp_nofold(0xc0a80001, 0xc0a800c7, 64, 17, 0);
        #[cfg(target_endian = "little")]
        let expect = 0x8150_51c9u32;
        #[cfg(target_endian = "big")]
        let expect = 0x8150_011au32;
        assert_eq!(got, expect);
    }

    #[test]
    fn do_csum_alignment_independent() {
        let data = [0x45u8, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00];
        let expect = do_csum_ref(&data);
        let mut backing = [0u8; 12];
        for off in 0..4 {
            backing[off..off + data.len()].copy_from_slice(&data);
            assert_eq!(do_csum(&backing[off..off + data.len()]), expect);
        }
    }

    #[test]
    fn facade_short_circuits_non_positive_len() {
        // A NULL buffer must not be dereferenced when len <= 0.
        let null: *const u8 = core::ptr::null();
        assert_eq!(unsafe { csum_partial_rs(null, 0, 0xdead) }, 0xdead);
        assert_eq!(unsafe { csum_partial_rs(null, -1, 0xdead) }, 0xdead);
        assert_eq!(unsafe { ip_compute_csum_rs(null, 0) }, 0xffff);
        assert_eq!(unsafe { ip_compute_csum_rs(null, -1) }, 0xffff);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn do_csum_ref(buff: &[u8]) -> u32 {
        // Independent RFC 1071 reference: sum the 16-bit big-endian words,
        // pad an odd trailing byte high, fold to 16 bits, then byte-swap on
        // little-endian to match do_csum()'s returned __wsum form.
        let mut sum = 0u32;
        let mut chunks = buff.chunks_exact(2);
        for w in &mut chunks {
            sum += u16::from_be_bytes([w[0], w[1]]) as u32;
        }
        if !chunks.remainder().is_empty() {
            sum += (chunks.remainder()[0] as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let sum = sum as u16;
        #[cfg(target_endian = "little")]
        let sum = sum.swap_bytes();
        sum as u32
    }

    #[test]
    fn do_csum_matches_reference() {
        let data: &[&[u8]] = &[
            b"",
            b"a",
            b"ab",
            b"abc",
            b"abcd",
            b"abcde",
            b"123456789",
            b"The quick brown fox jumps over the lazy dog",
            &[0xff, 0x00, 0x55, 0xaa, 0x01, 0xfe, 0x80],
        ];
        for d in data {
            assert_eq!(do_csum(d), do_csum_ref(d), "buffer {d:?}");
        }
    }

    #[test]
    fn ip_compute_csum_ipv4_header() {
        // RFC 1071 IPv4 header with the checksum field zeroed; its on-wire
        // checksum is 0xb861.
        let hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let expect = 0xb861u16;
        #[cfg(target_endian = "little")]
        let expect = expect.swap_bytes();
        assert_eq!(ip_compute_csum(&hdr), expect);
    }

    #[test]
    fn csum_partial_adds_with_carry() {
        // do_csum of [0x01, 0x02] is 0x0201 on little-endian, 0x0102 on
        // big-endian. Values verified against the C algorithm's 32-bit
        // one's-complement add with end-around carry.
        #[cfg(target_endian = "little")]
        {
            assert_eq!(csum_partial(&[0x01, 0x02], 0xffff), 0x10200);
            assert_eq!(csum_partial(&[0x01, 0x02], 0xffff_ffff), 0x0201);
        }
        #[cfg(target_endian = "big")]
        {
            assert_eq!(csum_partial(&[0x01, 0x02], 0xffff), 0x10101);
            assert_eq!(csum_partial(&[0x01, 0x02], 0xffff_ffff), 0x0102);
        }
        assert_eq!(csum_partial(&[], 0xdead), 0xdead);
    }

    #[test]
    fn csum_tcpudp_nofold_pseudohdr() {
        // saddr=192.168.0.1, daddr=192.168.0.199, len=64, proto=17 (UDP), sum=0.
        // The four u32 terms overflow 32 bits; from64to32 folds the carry back.
        let got = csum_tcpudp_nofold(0xc0a80001, 0xc0a800c7, 64, 17, 0);
        #[cfg(target_endian = "little")]
        let expect = 0x8150_51c9u32;
        #[cfg(target_endian = "big")]
        let expect = 0x8150_011au32;
        assert_eq!(got, expect);
    }

    #[test]
    fn do_csum_alignment_independent() {
        // The result must not depend on the buffer's address alignment. Place
        // the same bytes at offsets 0..3 so the odd / 2-mod-4 / 4-aligned
        // paths of do_csum() all execute.
        let data = [0x45u8, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00];
        let expect = do_csum_ref(&data);
        let mut backing = [0u8; 12];
        for off in 0..4 {
            backing[off..off + data.len()].copy_from_slice(&data);
            assert_eq!(
                do_csum(&backing[off..off + data.len()]),
                expect,
                "offset {off}"
            );
        }
    }
}
