// SPDX-License-Identifier: GPL-2.0

//! xxHash32 and xxHash64, mirrors of `lib/xxhash.c`.
//!
//! Counterparts of the functions in `lib/xxhash.c`: `xxh32()`, `xxh64()`,
//! `xxh64_reset()`, `xxh64_update()` and `xxh64_digest()`. All five are
//! exported with plain `EXPORT_SYMBOL` (non-GPL), so the C file keeps the
//! ABI and forwards to the `extern "C"` facade in `kernel::xxhash` when
//! `CONFIG_RUST` is enabled; with `CONFIG_RUST=n` the original C
//! implementation is used instead, so a kernel without Rust support still
//! links.
//!
//! # State layout contract
//!
//! [`Xxh64State`] keeps the field order and types of `struct xxh64_state`
//! in `include/linux/xxhash.h`; the facade in `kernel::xxhash` is the only
//! place that casts between the two, and it never allocates the struct, it
//! only reads and writes the C caller's memory. `mem64` is byte storage in
//! C (`lib/xxhash.c` fills and reads it through `memcpy`), so this port
//! reads and writes it as raw bytes as well; the little-endian loads of
//! `read_le32` and `read_le64` keep the same bytes on every endianness.
//!
//! # Removal path
//!
//! The C file stays as the carrier of the five `EXPORT_SYMBOL`s; Rust only
//! emits `EXPORT_SYMBOL_GPL` (`EXPORT_SYMBOL_RUST_GPL` in `rust/exports.c`),
//! so the exports cannot move. The C bodies can be reclaimed once their last
//! C callers migrate.

use core::mem::size_of;

const PRIME32_1: u32 = 2654435761;
const PRIME32_2: u32 = 2246822519;
const PRIME32_3: u32 = 3266489917;
const PRIME32_4: u32 = 668265263;
const PRIME32_5: u32 = 374761393;

const PRIME64_1: u64 = 11400714785074694791;
const PRIME64_2: u64 = 14029467366897019727;
const PRIME64_3: u64 = 1609587929392839161;
const PRIME64_4: u64 = 9650029242287828579;
const PRIME64_5: u64 = 2870177450012600261;

fn rotl32(x: u32, r: u32) -> u32 {
    x.rotate_left(r)
}

fn rotl64(x: u64, r: u32) -> u64 {
    x.rotate_left(r)
}

fn read_le32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

fn read_le64(p: &[u8]) -> u64 {
    u64::from_le_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]])
}

fn xxh32_round(seed: u32, input: u32) -> u32 {
    let seed = seed.wrapping_add(input.wrapping_mul(PRIME32_2));
    let seed = rotl32(seed, 13);
    seed.wrapping_mul(PRIME32_1)
}

/// `xxh32()`, mirrors `lib/xxhash.c`.
pub fn xxh32(input: &[u8], seed: u32) -> u32 {
    let len = input.len();
    let mut p = 0;

    let mut h32 = if len >= 16 {
        let limit = len - 16;
        let mut v1 = seed.wrapping_add(PRIME32_1).wrapping_add(PRIME32_2);
        let mut v2 = seed.wrapping_add(PRIME32_2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(PRIME32_1);

        loop {
            v1 = xxh32_round(v1, read_le32(&input[p..]));
            p += 4;
            v2 = xxh32_round(v2, read_le32(&input[p..]));
            p += 4;
            v3 = xxh32_round(v3, read_le32(&input[p..]));
            p += 4;
            v4 = xxh32_round(v4, read_le32(&input[p..]));
            p += 4;
            if p > limit {
                break;
            }
        }

        rotl32(v1, 1)
            .wrapping_add(rotl32(v2, 7))
            .wrapping_add(rotl32(v3, 12))
            .wrapping_add(rotl32(v4, 18))
    } else {
        seed.wrapping_add(PRIME32_5)
    };

    h32 = h32.wrapping_add(len as u32);

    while p + 4 <= len {
        h32 = h32.wrapping_add(read_le32(&input[p..]).wrapping_mul(PRIME32_3));
        h32 = rotl32(h32, 17).wrapping_mul(PRIME32_4);
        p += 4;
    }

    while p < len {
        h32 = h32.wrapping_add(u32::from(input[p]).wrapping_mul(PRIME32_5));
        h32 = rotl32(h32, 11).wrapping_mul(PRIME32_1);
        p += 1;
    }

    h32 ^= h32 >> 15;
    h32 = h32.wrapping_mul(PRIME32_2);
    h32 ^= h32 >> 13;
    h32 = h32.wrapping_mul(PRIME32_3);
    h32 ^= h32 >> 16;

    h32
}

fn xxh64_round(acc: u64, input: u64) -> u64 {
    let acc = acc.wrapping_add(input.wrapping_mul(PRIME64_2));
    let acc = rotl64(acc, 31);
    acc.wrapping_mul(PRIME64_1)
}

fn xxh64_merge_round(acc: u64, val: u64) -> u64 {
    let val = xxh64_round(0, val);
    let acc = acc ^ val;
    acc.wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4)
}

/// `xxh64()`, mirrors `lib/xxhash.c`.
pub fn xxh64(input: &[u8], seed: u64) -> u64 {
    let len = input.len();
    let mut p = 0;

    let mut h64 = if len >= 32 {
        let limit = len - 32;
        let mut v1 = seed.wrapping_add(PRIME64_1).wrapping_add(PRIME64_2);
        let mut v2 = seed.wrapping_add(PRIME64_2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(PRIME64_1);

        loop {
            v1 = xxh64_round(v1, read_le64(&input[p..]));
            p += 8;
            v2 = xxh64_round(v2, read_le64(&input[p..]));
            p += 8;
            v3 = xxh64_round(v3, read_le64(&input[p..]));
            p += 8;
            v4 = xxh64_round(v4, read_le64(&input[p..]));
            p += 8;
            if p > limit {
                break;
            }
        }

        let mut h64 = rotl64(v1, 1)
            .wrapping_add(rotl64(v2, 7))
            .wrapping_add(rotl64(v3, 12))
            .wrapping_add(rotl64(v4, 18));
        h64 = xxh64_merge_round(h64, v1);
        h64 = xxh64_merge_round(h64, v2);
        h64 = xxh64_merge_round(h64, v3);
        xxh64_merge_round(h64, v4)
    } else {
        seed.wrapping_add(PRIME64_5)
    };

    h64 = h64.wrapping_add(len as u64);

    while p + 8 <= len {
        let k1 = xxh64_round(0, read_le64(&input[p..]));

        h64 ^= k1;
        h64 = rotl64(h64, 27)
            .wrapping_mul(PRIME64_1)
            .wrapping_add(PRIME64_4);
        p += 8;
    }

    if p + 4 <= len {
        h64 ^= u64::from(read_le32(&input[p..])).wrapping_mul(PRIME64_1);
        h64 = rotl64(h64, 23)
            .wrapping_mul(PRIME64_2)
            .wrapping_add(PRIME64_3);
        p += 4;
    }

    while p < len {
        h64 ^= u64::from(input[p]).wrapping_mul(PRIME64_5);
        h64 = rotl64(h64, 11).wrapping_mul(PRIME64_1);
        p += 1;
    }

    h64 ^= h64 >> 33;
    h64 = h64.wrapping_mul(PRIME64_2);
    h64 ^= h64 >> 29;
    h64 = h64.wrapping_mul(PRIME64_3);
    h64 ^= h64 >> 32;

    h64
}

/// `struct xxh64_state` mirror. The field order and types must keep matching
/// `include/linux/xxhash.h`; see the module documentation for the layout
/// contract. On 32-bit targets the C struct packs to 76 bytes (4-byte `u64`
/// alignment) while Rust keeps 8-byte alignment and 80 bytes; every field
/// offset is still identical and this code never reads past `memsize`, the
/// last field, so the cast in `kernel::xxhash` stays sound there too.
#[repr(C)]
pub struct Xxh64State {
    total_len: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    v4: u64,
    mem64: [u64; 4],
    memsize: u32,
}

fn mem64_bytes(state: &Xxh64State) -> &[u8] {
    // SAFETY: the slice covers the whole mem64 field, which C fills and reads
    // as a raw byte buffer (lib/xxhash.c copies through memcpy).
    unsafe { core::slice::from_raw_parts(state.mem64.as_ptr().cast::<u8>(), size_of::<[u64; 4]>()) }
}

fn mem64_bytes_mut(state: &mut Xxh64State) -> &mut [u8] {
    // SAFETY: as above, but mutable; the returned slice borrows state.
    unsafe {
        core::slice::from_raw_parts_mut(
            state.mem64.as_mut_ptr().cast::<u8>(),
            size_of::<[u64; 4]>(),
        )
    }
}

/// `xxh64_reset()`, mirrors `lib/xxhash.c`. Writes every field, matching
/// the C `memset` plus seed expansion, so no prior initialization of the
/// state is required.
pub fn xxh64_reset(state: &mut Xxh64State, seed: u64) {
    state.total_len = 0;
    state.v1 = seed.wrapping_add(PRIME64_1).wrapping_add(PRIME64_2);
    state.v2 = seed.wrapping_add(PRIME64_2);
    state.v3 = seed;
    state.v4 = seed.wrapping_sub(PRIME64_1);
    state.mem64 = [0; 4];
    state.memsize = 0;
}

/// `xxh64_update()`, mirrors `lib/xxhash.c`. The NULL input check of the
/// C function lives in the `kernel::xxhash` facade; this side takes a slice.
pub fn xxh64_update(state: &mut Xxh64State, input: &[u8]) {
    let len = input.len();
    let mut p = 0;

    state.total_len = state.total_len.wrapping_add(len as u64);

    if state.memsize as usize + len < 32 {
        // Fill in the tmp buffer; mem64 is byte storage (lib/xxhash.c).
        let memsize = state.memsize as usize;
        mem64_bytes_mut(state)[memsize..memsize + len].copy_from_slice(input);
        state.memsize += len as u32;
        return;
    }

    if state.memsize != 0 {
        // The tmp buffer is full: top it up to 32 bytes and run the rounds
        // over it, then drop the buffered prefix from the input.
        let memsize = state.memsize as usize;
        let fill = 32 - memsize;
        let k1;
        let k2;
        let k3;
        let k4;
        {
            let buf = mem64_bytes_mut(state);
            buf[memsize..].copy_from_slice(&input[..fill]);
            k1 = read_le64(&buf[..8]);
            k2 = read_le64(&buf[8..16]);
            k3 = read_le64(&buf[16..24]);
            k4 = read_le64(&buf[24..32]);
        }
        state.v1 = xxh64_round(state.v1, k1);
        state.v2 = xxh64_round(state.v2, k2);
        state.v3 = xxh64_round(state.v3, k3);
        state.v4 = xxh64_round(state.v4, k4);
        p += fill;
        state.memsize = 0;
    }

    if p + 32 <= len {
        let limit = len - 32;
        let mut v1 = state.v1;
        let mut v2 = state.v2;
        let mut v3 = state.v3;
        let mut v4 = state.v4;

        loop {
            v1 = xxh64_round(v1, read_le64(&input[p..]));
            p += 8;
            v2 = xxh64_round(v2, read_le64(&input[p..]));
            p += 8;
            v3 = xxh64_round(v3, read_le64(&input[p..]));
            p += 8;
            v4 = xxh64_round(v4, read_le64(&input[p..]));
            p += 8;
            if p > limit {
                break;
            }
        }

        state.v1 = v1;
        state.v2 = v2;
        state.v3 = v3;
        state.v4 = v4;
    }

    if p < len {
        // Buffer the trailing bytes, always fewer than 32 here.
        let tail = &input[p..];
        mem64_bytes_mut(state)[..tail.len()].copy_from_slice(tail);
        state.memsize = tail.len() as u32;
    }
}

/// `xxh64_digest()`, mirrors `lib/xxhash.c`. The state is only read, so
/// the stream can continue after a digest, matching the C contract.
pub fn xxh64_digest(state: &Xxh64State) -> u64 {
    let buf = mem64_bytes(state);
    let b_end = state.memsize as usize;
    let mut p = 0;

    let mut h64 = if state.total_len >= 32 {
        let v1 = state.v1;
        let v2 = state.v2;
        let v3 = state.v3;
        let v4 = state.v4;

        let mut h64 = rotl64(v1, 1)
            .wrapping_add(rotl64(v2, 7))
            .wrapping_add(rotl64(v3, 12))
            .wrapping_add(rotl64(v4, 18));
        h64 = xxh64_merge_round(h64, v1);
        h64 = xxh64_merge_round(h64, v2);
        h64 = xxh64_merge_round(h64, v3);
        xxh64_merge_round(h64, v4)
    } else {
        state.v3.wrapping_add(PRIME64_5)
    };

    h64 = h64.wrapping_add(state.total_len);

    while p + 8 <= b_end {
        let k1 = xxh64_round(0, read_le64(&buf[p..]));

        h64 ^= k1;
        h64 = rotl64(h64, 27)
            .wrapping_mul(PRIME64_1)
            .wrapping_add(PRIME64_4);
        p += 8;
    }

    if p + 4 <= b_end {
        h64 ^= u64::from(read_le32(&buf[p..])).wrapping_mul(PRIME64_1);
        h64 = rotl64(h64, 23)
            .wrapping_mul(PRIME64_2)
            .wrapping_add(PRIME64_3);
        p += 4;
    }

    while p < b_end {
        h64 ^= u64::from(buf[p]).wrapping_mul(PRIME64_5);
        h64 = rotl64(h64, 11).wrapping_mul(PRIME64_1);
        p += 1;
    }

    h64 ^= h64 >> 33;
    h64 = h64.wrapping_mul(PRIME64_2);
    h64 ^= h64 >> 29;
    h64 = h64.wrapping_mul(PRIME64_3);
    h64 ^= h64 >> 32;

    h64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zeroed_state() -> Xxh64State {
        // SAFETY: an all-zero Xxh64State is a valid value; xxh64_reset writes
        // every field before any read.
        unsafe { core::mem::zeroed::<Xxh64State>() }
    }

    // The testmgr vectors: crypto/testmgr.h xxhash64_tv_template, seed 0 and
    // seed 0x9e3779b1 (the little-endian read of the 8-byte key
    // b1 79 37 9e 00 00 00 00). Digest bytes are little-endian.
    const V14: &[u8] = &[
        0x40, 0x8b, 0xb8, 0x41, 0xe4, 0x42, 0x15, 0x2d, 0x88, 0xc7, 0x9a, 0x09, 0x1a, 0x9b,
    ];

    #[test]
    fn xxh64_one_shot_testmgr_vectors() {
        assert_eq!(xxh64(b"", 0), 0xef46_db37_51d8_e999);
        assert_eq!(xxh64(&[0x40], 0), 0xd059_eb88_aa91_5c20);
        assert_eq!(xxh64(V14, 0), 0x4a37_a192_a92b_e8a8);
        assert_eq!(xxh64(b"", 0x9e37_79b1), 0xac75_fda2_929b_17ef);
        assert_eq!(xxh64(&[0x40], 0x9e37_79b1), 0x719e_c402_144f_70d1);
        assert_eq!(xxh64(V14, 0x9e37_79b1), 0x641c_e237_8efe_cda4);
    }

    #[test]
    fn xxh64_stream_matches_one_shot() {
        // The streaming API must agree with the one-shot API for every split
        // of the same input, crossing the 32-byte buffer boundaries.
        let data: Vec<u8> = (0..=255u8).cycle().take(300).collect();
        let seeds = [0u64, 1, 0x9e37_79b1, u64::MAX];

        for &seed in &seeds {
            for split in 0..=data.len() {
                let mut state = zeroed_state();
                xxh64_reset(&mut state, seed);
                xxh64_update(&mut state, &data[..split]);
                xxh64_update(&mut state, &data[split..]);
                assert_eq!(xxh64_digest(&state), xxh64(&data, seed));
            }
        }
    }

    #[test]
    fn xxh64_stream_state_reuse() {
        // A digest must not consume the state (include/linux/xxhash.h
        // documents that the stream can continue after xxh64_digest()).
        let mut state = zeroed_state();
        xxh64_reset(&mut state, 0x9e37_79b1);
        xxh64_update(&mut state, b"prefix");
        assert_eq!(xxh64_digest(&state), xxh64(b"prefix", 0x9e37_79b1));
        xxh64_update(&mut state, b" more");
        assert_eq!(xxh64_digest(&state), xxh64(b"prefix more", 0x9e37_79b1));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn state_layout_matches_c() {
        use core::mem::{offset_of, size_of};
        // struct xxh64_state in include/linux/xxhash.h on 64-bit targets:
        // total_len, v1..v4, mem64[4], memsize, 80 bytes with 8-byte
        // alignment.
        assert_eq!(size_of::<Xxh64State>(), 80);
        assert_eq!(offset_of!(Xxh64State, total_len), 0);
        assert_eq!(offset_of!(Xxh64State, v1), 8);
        assert_eq!(offset_of!(Xxh64State, v2), 16);
        assert_eq!(offset_of!(Xxh64State, v3), 24);
        assert_eq!(offset_of!(Xxh64State, v4), 32);
        assert_eq!(offset_of!(Xxh64State, mem64), 40);
        assert_eq!(offset_of!(Xxh64State, memsize), 72);
    }

    #[test]
    fn xxh64_reset_writes_every_field() {
        let mut state = zeroed_state();
        xxh64_reset(&mut state, 0x9e37_79b1);
        assert_eq!(state.total_len, 0);
        assert_eq!(state.memsize, 0);
        assert_eq!(xxh64_digest(&state), xxh64(b"", 0x9e37_79b1));
    }

    #[test]
    fn xxh32_spec_vectors() {
        // xxHash32 spec vectors (seed 0), cross-checked against lib/xxhash.c.
        assert_eq!(xxh32(b"", 0), 0x02cc_5d05);
        assert_eq!(xxh32(b"a", 0), 0x550d_7456);
        assert_eq!(xxh32(b"as", 0), 0x9d5a_0464);
        assert_eq!(xxh32(b"asd", 0), 0x3d83_552b);
        assert_eq!(xxh32(b"asdf", 0), 0x5e70_2c32);
    }
}
