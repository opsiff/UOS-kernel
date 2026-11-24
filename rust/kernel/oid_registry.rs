// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the ASN.1 OID registry, the C ABI facade for
//! `lib/oid_registry.c`.
//!
//! `lib/oid_registry.c` cannot call the Rust API directly: it goes through
//! these `extern "C"` symbols, and it keeps doing so, because the C file
//! carries the `EXPORT_SYMBOL_GPL()`s.  With `CONFIG_RUST=n` the original
//! C implementation in `lib/oid_registry.c` is used instead, so a kernel
//! without Rust support still links.
//!
//! The three entry points mirror `look_up_OID()` (lib/oid_registry.c:26-93),
//! `parse_OID()` (lib/oid_registry.c:106-116) and `sprint_oid()`
//! (lib/oid_registry.c:130-174) of the baseline commit.  All three exports
//! are GPL-only, so the end state is whole-file deletion, not a permanent
//! C shim (the same removal shape as rust/kernel/base64.rs).
//!
//! `CONFIG_OID_REGISTRY` is a select-only tristate: in-tree selectors such
//! as `CIFS` and `SMB_SERVER` are tristate, so the C forwarder object can
//! be built as a module while the Rust implementation stays in the built-in
//! `kernel.o`.  The three `_rs` symbols therefore keep their automatic
//! `EXPORT_SYMBOL_RUST_GPL` export (rust/Makefile `rust_exports`) instead
//! of being excluded: the same exception the filter already grants
//! `polynomial_calc_rs` for the tristate `CONFIG_POLYNOMIAL`.
//!
//! The lookup tables in `oid_registry_data` are generated at C build time
//! by `lib/build_OID_registry` from the comments in
//! `include/linux/oid_registry.h`; the Rust copy is produced by the
//! deterministic `rust/scripts/extract_oid_tables.py` extraction (L0102
//! table-file rule) and is verified byte-for-byte against the C generated
//! file in the gate-B criteria.  When an OID is added to the header, the
//! tables here must be regenerated with that script.
//!
//! # Divergence from C
//!
//! `sprint_oid()` formats with hand-rolled decimal conversion instead of
//! `snprintf()`; the truncation semantics are identical (at most
//! `bufsize - 1` payload bytes plus a NUL are written and the full
//! would-be length is returned, the `count >= bufsize` check of the C
//! code), because several callers print the buffer without checking the
//! return value (see commit 8dfd2f22d3bf3 ("509: fix printing uninitialized
//! stack memory when OID is empty")).  The intermediate continuation number
//! accumulates in `u64` with wrapping shifts, mirroring the C
//! `unsigned long` on 64-bit kernels; on 32-bit kernels the C
//! `unsigned long` wraps at 32 bits while `u64` does not, so over-long
//! continuation sequences print different arc values there.  This line is
//! exercised on x86_64 only (gate B M1/M2 on .100/.95); the divergence is
//! deliberately not papered over with a 32-bit emulation.
//!
//! The hash accumulator is `usize` where the C code uses `unsigned int`
//! (lib/oid_registry.c:31): the two wrap widths differ above 32 bits, but
//! the folded hash only reads the low byte of four shifted copies, whose
//! bits all lie in the low 32 bits, so the two implementations agree
//! bit-for-bit on every input.

use core::ffi::{c_int, c_void};

mod oid_registry_data;
use oid_registry_data::{OID_DATA, OID_INDEX, OID_NR, OID_SEARCH};

/// `ASN1_OID` (include/linux/asn1.h, `enum asn1_tag`): the ASN.1 tag
/// byte of an object identifier.
const ASN1_OID: u8 = 6;

/// `-EBADMSG` (include/uapi/asm-generic/errno.h, value 74).
const EBADMSG: c_int = -74;

/// `-ENOBUFS` (include/uapi/asm-generic/errno.h, value 105).
const ENOBUFS: c_int = -105;

/// `look_up_OID()` core: find the OID registration for `octets`
/// (lib/oid_registry.c:34-92).
///
/// The hash computation mirrors the C `unsigned int` accumulator
/// including the truncating underflow of `datasize - 1` for an empty
/// input (which folds to 0 in the low byte after the XOR, so an empty OID
/// is never found) and the wrap of `octets[i] * 33`; the crate-level
/// note explains why the wider `usize` accumulator is equivalent.
fn look_up(octets: &[u8]) -> usize {
    let mut hash = octets.len().wrapping_sub(1);
    for &b in octets {
        hash = hash.wrapping_add((b as usize).wrapping_mul(33));
    }
    hash = (hash >> 24) ^ (hash >> 16) ^ (hash >> 8) ^ hash;
    hash &= 0xff;

    // Binary search over the table in ascending (hash, size, reverse
    // value) order (lib/oid_registry.c:42-90).
    let mut i = 0usize;
    let mut k = OID_SEARCH.len();
    while i < k {
        let j = (i + k) / 2;

        let xhash = OID_SEARCH[j].0;
        if xhash > hash as u8 {
            k = j;
            continue;
        }
        if xhash < hash as u8 {
            i = j + 1;
            continue;
        }

        let oid = OID_SEARCH[j].1 as usize;
        let len = (OID_INDEX[oid + 1] - OID_INDEX[oid]) as usize;
        if len > octets.len() {
            k = j;
            continue;
        }
        if len < octets.len() {
            i = j + 1;
            continue;
        }

        // Variation is most likely to be at the tail end of the OID, so do
        // the comparison in reverse (same as lib/oid_registry.c:72-86).
        let mut l = len;
        let mut matched = true;
        while l > 0 {
            l -= 1;
            let a = OID_DATA[OID_INDEX[oid] as usize + l];
            let b = octets[l];
            if a > b {
                k = j;
                matched = false;
                break;
            }
            if a < b {
                i = j + 1;
                matched = false;
                break;
            }
        }
        if matched {
            return oid;
        }
    }

    OID_NR
}

/// `look_up_OID()`, C ABI entry point, see include/linux/oid_registry.h.
///
/// Returns the `enum OID` value (as its underlying `int`) for the OID
/// in `data`, or `OID__NR` if the OID is not registered.
///
/// # Safety
///
/// `data` must point to `datasize` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn look_up_OID_rs(data: *const c_void, datasize: usize) -> c_int {
    // SAFETY: `data` points to `datasize` readable bytes per the
    // contract, and the slice is only read for the duration of this call.
    let octets = unsafe { core::slice::from_raw_parts(data.cast::<u8>(), datasize) };
    look_up(octets) as c_int
}

/// `parse_OID()`, C ABI entry point, see include/linux/oid_registry.h.
///
/// Parses an OID in the format `ASN1_OID | length | oid` where the length
/// byte must equal `datasize - 2` (lib/oid_registry.c:106-116).
/// `-EBADMSG` is returned if the bytestream is too short or malformed.
///
/// # Safety
///
/// `data` must point to `datasize` readable bytes and `oid` to a
/// writable `enum OID` (C ABI: `int`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn parse_OID_rs(
    data: *const c_void,
    datasize: usize,
    oid: *mut c_int,
) -> c_int {
    // Two header bytes and at least one payload byte (lib/oid_registry.c:110).
    if datasize < 3 {
        return EBADMSG;
    }
    // SAFETY: `datasize >= 3`, so the first two bytes are readable.
    let v = unsafe { core::slice::from_raw_parts(data.cast::<u8>(), datasize) };
    if v[0] != ASN1_OID || v[1] as usize != datasize - 2 {
        return EBADMSG;
    }
    // SAFETY: `oid` is a writable `enum OID` per the contract, and the
    // written value is in the `0..=OID__NR` range of `enum OID`.
    unsafe {
        *oid = look_up(&v[2..]) as c_int;
    }
    0
}

/// Bounded writer over a caller-provided C buffer with
/// `snprintf()`-identical truncation semantics: at most `rem - 1`
/// payload bytes plus a NUL are written, and the full would-be length is
/// returned, exactly like the C `snprintf` return value.
struct OutBuf {
    buf: *mut u8,
    rem: usize,
}

impl OutBuf {
    /// Creates a writer over `bufsize` writable bytes starting at `buf`.
    ///
    /// # Safety
    ///
    /// `buf` must point to `bufsize` writable bytes.
    unsafe fn new(buf: *mut u8, bufsize: usize) -> Self {
        Self { buf, rem: bufsize }
    }

    /// Writes `s` like `snprintf` and returns the would-be length.
    fn write(&mut self, s: &[u8]) -> usize {
        let copy = if self.rem > 0 {
            core::cmp::min(s.len(), self.rem - 1)
        } else {
            0
        };
        // SAFETY: `buf` starts out pointing to `bufsize` writable bytes
        // and advances by at most `rem - 1` bytes per call, so
        // `buf..buf + copy` stays inside the caller buffer and the NUL at
        // `buf + copy` is at most `rem - 1` bytes past the start.
        unsafe {
            core::ptr::copy_nonoverlapping(s.as_ptr(), self.buf, copy);
            if self.rem > 0 {
                *self.buf.add(copy) = 0;
            }
        }
        // SAFETY: `copy` never exceeds the remaining writable payload.
        self.buf = unsafe { self.buf.add(copy) };
        self.rem -= copy;
        s.len()
    }
}

/// Formats `v` in decimal into `tmp` (little-endian first) and returns
/// the digit count.  `u64` needs at most 20 digits.
fn itoa(v: u64, tmp: &mut [u8; 20]) -> usize {
    let mut n = 0;
    let mut x = v;
    loop {
        tmp[n] = b'0' + (x % 10) as u8;
        n += 1;
        x /= 10;
        if x == 0 {
            break;
        }
    }
    tmp[..n].reverse();
    n
}

/// `sprint_oid()`, C ABI entry point, see include/linux/oid_registry.h.
///
/// Renders the OID into `buffer` in `a.b.c.d` format and returns the
/// number of bytes written.  `-EBADMSG` is returned if the data cannot be
/// interpreted and `-ENOBUFS` if the buffer was too small
/// (lib/oid_registry.c:119-174).
///
/// # Safety
///
/// `data` must point to `datasize` readable bytes and `buffer` to
/// `bufsize` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sprint_oid_rs(
    data: *const c_void,
    datasize: usize,
    buffer: *mut u8,
    bufsize: usize,
) -> c_int {
    // SAFETY: `data` points to `datasize` readable bytes per the
    // contract, and the slice is only read for the duration of this call.
    let v = unsafe { core::slice::from_raw_parts(data.cast::<u8>(), datasize) };
    // SAFETY: `buffer` points to `bufsize` writable bytes per the
    // contract.
    let mut out = unsafe { OutBuf::new(buffer, bufsize) };

    if v.is_empty() {
        // The "(bad)" marker is written even on the error path because
        // callers print the buffer without checking the return value
        // (commit 8dfd2f22d3bf3 ("509: fix printing uninitialized stack
        // memory when OID is empty"), lib/oid_registry.c:171-173).
        out.write(b"(bad)");
        return EBADMSG;
    }

    let mut ret: usize = 0;

    // The first byte carries two arcs, rendered as "%u.%u" with n / 40 and
    // n % 40 (lib/oid_registry.c:141-142); "6.39" is the widest, 4 bytes.
    {
        let n = v[0];
        let mut seg = [0u8; 4];
        let mut tmp = [0u8; 20];
        let a = itoa((n / 40) as u64, &mut tmp);
        seg[..a].copy_from_slice(&tmp[..a]);
        seg[a] = b'.';
        let b = itoa((n % 40) as u64, &mut tmp);
        seg[a + 1..a + 1 + b].copy_from_slice(&tmp[..b]);
        // The C check compares the would-be length against the bufsize in
        // effect at this call, i.e. the remaining capacity before the
        // write (lib/oid_registry.c:142-144).
        let before = out.rem;
        let count = out.write(&seg[..a + 1 + b]);
        if count >= before {
            return ENOBUFS;
        }
        ret += count;
    }

    let mut pos = 1usize;
    while pos < datasize {
        let n = v[pos];
        pos += 1;

        let num: u64;
        if n & 0x80 == 0 {
            num = n as u64;
        } else {
            let mut acc = (n & 0x7f) as u64;
            loop {
                if pos >= datasize {
                    out.write(b"(bad)");
                    return EBADMSG;
                }
                let n2 = v[pos];
                pos += 1;
                acc = acc.wrapping_shl(7) | ((n2 & 0x7f) as u64);
                if n2 & 0x80 == 0 {
                    break;
                }
            }
            num = acc;
        }

        // ".%lu" (lib/oid_registry.c:162): the dot plus the decimal
        // continuation value; at most 21 bytes.
        let mut seg = [0u8; 21];
        let mut tmp = [0u8; 20];
        seg[0] = b'.';
        let d = itoa(num, &mut tmp);
        seg[1..1 + d].copy_from_slice(&tmp[..d]);
        // Same check as the first arc, against the remaining capacity in
        // effect at this call (lib/oid_registry.c:162-164).
        let before = out.rem;
        let count = out.write(&seg[..1 + d]);
        if count >= before {
            return ENOBUFS;
        }
        ret += count;
    }

    ret as c_int
}
