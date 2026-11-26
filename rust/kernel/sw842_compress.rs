// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the 842 software compressor, the C ABI facade for
//! lib/842/842_compress.c.
//!
//! The C file carries the EXPORT_SYMBOL_GPL() and keeps it in both states.
//! With CONFIG_RUST=y it forwards to the extern C symbol below; with
//! CONFIG_RUST=n the original C implementation under the #else is used
//! instead, so a kernel without Rust support still links.  842_COMPRESS is
//! tristate, so 842_compress.ko links against this symbol and it keeps the
//! automatic GPL export (lib/zstd/zstd_common_module.c precedent).
//!
//! The entry point mirrors sw842_compress() (lib/842/842_compress.c:477).
//! This is a byte-for-byte port of the C implementation, including the
//! comp_ops template table (:38), the MSB-first bitstream writer
//! add_bits() (:167) with its three split-to-fit paths (:154), the three
//! hlist-based hashtables (find_index() :122, replace_hash() :139 with the
//! kernel's hash_64() and hash_32() bucket functions), the template search
//! (check_template() :380, process_next() :442) and the big-endian CRC-32
//! trailer computed by crate::algo::crc32table::crc32_be_base()
//! (lib/crc/crc32-main.c, already merged).  The compressed stream is
//! byte-identical to the C output on the same input; the differential
//! harness in .work/tmp/sw842-smoke/ proves it (see the review reports).
//!
//! The workspace wmem handed in by the callers (crypto/842.c and
//! drivers/block/zram/backend_842.c both kmalloc(SW842_MEM_COMPRESS)) is
//! interpreted as the private Workspace layout below.  It replaces
//! struct sw842_param (lib/842/842_compress.c:88), which lives inside the
//! #else branch of the C file and is never shared across the two states,
//! and it is at most SW842_MEM_COMPRESS (0xf000) bytes, the same
//! compile-time bound the C code enforces with
//! BUILD_BUG_ON(sizeof(*p) > SW842_MEM_COMPRESS).
//!
//! # Deviation from C
//!
//! The C implementation increments the debugfs template counters in
//! lib/842/842_debugfs.h when the template_counts module parameter is
//! set.  The counters are static to the C translation unit, so the Rust
//! port cannot reach them without new helpers; they stay at zero under
//! CONFIG_RUST=y while the debugfs files themselves remain registered by
//! the C shell.  The compressed stream is unaffected and template_counts
//! defaults to off.  The pr_debug() and pr_err() traces are dropped as
//! well; every return code is preserved.
//!
//! # Removal path
//!
//! The C implementation can be deleted once the consumers no longer
//! reference it in the CONFIG_RUST=n configuration:
//!
//! 1. No call sites left: git grep -nwE 'sw842_compress' -- '*.c' '*.h'
//!    must show only the declaration in include/linux/sw842.h and the
//!    #else fallback itself.
//! 2. The file keeps one EXPORT_SYMBOL_GPL(), GPL-only, so the file is
//!    Track A.  Its RUST=n consumers (crypto/842.c,
//!    drivers/block/zram/backend_842.c) must disappear or migrate first,
//!    so the practical end state is the two-state shell, not deletion.

use core::ffi::{c_int, c_void};

use crate::algo::crc32table::crc32_be_base;

// lib/842/842.h constants, byte-exact copies.
const OP_REPEAT: u8 = 0x1B;
const OP_ZEROS: u8 = 0x1C;
const OP_END: u8 = 0x1E;

// sw-only template, used for input buffers that are not a multiple of 8.
const OP_SHORT_DATA: u8 = 0x1D;

const OP_BITS: u8 = 5;
const REPEAT_BITS: u8 = 6;
const SHORT_DATA_BITS: u8 = 3;
const I2_BITS: u8 = 8;
const I4_BITS: u8 = 9;
const I8_BITS: u8 = 8;
const CRC_BITS: u8 = 32;

const REPEAT_BITS_MAX: u8 = 0x3f;
const SHORT_DATA_BITS_MAX: u8 = 0x7;

const OP_ACTION_INDEX: u8 = 0x10;
const OP_ACTION_DATA: u8 = 0x20;
const OP_ACTION_NOOP: u8 = 0x40;
const OP_AMOUNT: u8 = 0x0f;
const OP_AMOUNT_0: u8 = 0x00;
const OP_AMOUNT_2: u8 = 0x02;
const OP_AMOUNT_4: u8 = 0x04;
const OP_AMOUNT_8: u8 = 0x08;

const D2: u8 = OP_ACTION_DATA | OP_AMOUNT_2;
const D4: u8 = OP_ACTION_DATA | OP_AMOUNT_4;
const D8: u8 = OP_ACTION_DATA | OP_AMOUNT_8;
const I2: u8 = OP_ACTION_INDEX | OP_AMOUNT_2;
const I4: u8 = OP_ACTION_INDEX | OP_AMOUNT_4;
const I8: u8 = OP_ACTION_INDEX | OP_AMOUNT_8;
const N0: u8 = OP_ACTION_NOOP | OP_AMOUNT_0;

/// The regular template count, not including the special templates.
const OPS_MAX: usize = 0x1a;

const SW842_HASHTABLE8_BITS: u32 = 10;
const SW842_HASHTABLE4_BITS: u32 = 11;
const SW842_HASHTABLE2_BITS: u32 = 10;

const EINVAL: c_int = -22;
const ENOSPC: c_int = -28;

const INDEX_NOT_FOUND: i32 = -1;
const INDEX_NOT_CHECKED: i32 = -2;

/// include/linux/sw842.h, the workspace bound shared with the C callers.
const SW842_MEM_COMPRESS: usize = 0xf000;

/// The comp_ops template table (lib/842/842_compress.c:38): four op bytes
/// and the 5-bit template code in the low bits of the last byte.
static COMP_OPS: [[u8; 5]; OPS_MAX] = [
    [I8, N0, N0, N0, 0x19], /* 8 */
    [I4, I4, N0, N0, 0x18], /* 18 */
    [I4, I2, I2, N0, 0x17], /* 25 */
    [I2, I2, I4, N0, 0x13], /* 25 */
    [I2, I2, I2, I2, 0x12], /* 32 */
    [I4, I2, D2, N0, 0x16], /* 33 */
    [I4, D2, I2, N0, 0x15], /* 33 */
    [I2, D2, I4, N0, 0x0e], /* 33 */
    [D2, I2, I4, N0, 0x09], /* 33 */
    [I2, I2, I2, D2, 0x11], /* 40 */
    [I2, I2, D2, I2, 0x10], /* 40 */
    [I2, D2, I2, I2, 0x0d], /* 40 */
    [D2, I2, I2, I2, 0x08], /* 40 */
    [I4, D4, N0, N0, 0x14], /* 41 */
    [D4, I4, N0, N0, 0x04], /* 41 */
    [I2, I2, D4, N0, 0x0f], /* 48 */
    [I2, D2, I2, D2, 0x0c], /* 48 */
    [I2, D4, I2, N0, 0x0b], /* 48 */
    [D2, I2, I2, D2, 0x07], /* 48 */
    [D2, I2, D2, I2, 0x06], /* 48 */
    [D4, I2, I2, N0, 0x03], /* 48 */
    [I2, D2, D4, N0, 0x0a], /* 56 */
    [D2, I2, D4, N0, 0x05], /* 56 */
    [D4, I2, D2, N0, 0x02], /* 56 */
    [D4, D2, I2, N0, 0x01], /* 56 */
    [D8, N0, N0, N0, 0x00], /* 64 */
];

/// The mask of the top b bits of a byte (bmask in the C code).
const BMASK: [u8; 8] = [0x00, 0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe];

/// include/linux/hashtable.h hash_64(), byte-exact copy.  The bucket index
/// depends on this exact sequence because it orders the hash chains and
/// the chain order is part of the compressed stream.
#[inline]
fn hash_64(val: u64, bits: u32) -> u32 {
    let mut hash = val;
    let mut n = hash;
    n <<= 18;
    hash = hash.wrapping_sub(n);
    n <<= 33;
    hash = hash.wrapping_sub(n);
    n <<= 3;
    hash = hash.wrapping_add(n);
    n <<= 3;
    hash = hash.wrapping_sub(n);
    n <<= 4;
    hash = hash.wrapping_add(n);
    n <<= 2;
    hash = hash.wrapping_add(n);
    (hash >> (64 - bits)) as u32
}

/// include/linux/hashtable.h hash_32() (hash_min() picks it for the u32
/// and u16 keys of the 4- and 2-byte tables).
#[inline]
fn hash_32(val: u32, bits: u32) -> u32 {
    val.wrapping_mul(0x61c8_8647) >> (32 - bits)
}

/// The private layout placed in the caller's wmem workspace.  It mirrors
/// struct sw842_param (lib/842/842_compress.c:88) with the kernel hlists
/// replaced by fixed arrays of bucket heads and doubly linked slots; a
/// prev of HEAD marks the bucket head, UNLINKED mirrors the C pprev == NULL
/// state that hash_del() / hlist_del_init() treats as a no-op.
struct Workspace {
    data8: u64,
    data4: [u32; 2],
    data2: [u16; 4],
    heads8: [i32; 1024],
    next8: [i32; 256],
    prev8: [i32; 256],
    node8: [u64; 256],
    heads4: [i32; 2048],
    next4: [i32; 512],
    prev4: [i32; 512],
    node4: [u32; 512],
    heads2: [i32; 1024],
    next2: [i32; 256],
    prev2: [i32; 256],
    node2: [u16; 256],
}

/// A slot at the head of its bucket (in the C hlist the pprev of the chain
/// head points into the bucket's own first pointer).
const HEAD: i32 = -1;
/// A slot that is not in any bucket (pprev == NULL in the C hlist, what
/// hlist_unhashed() checks).
const UNLINKED: i32 = -2;

impl Workspace {
    fn init(&mut self) {
        self.data8 = 0;
        self.data4 = [0; 2];
        self.data2 = [0; 4];
        self.heads8.fill(-1);
        self.next8.fill(-1);
        self.prev8.fill(UNLINKED);
        self.node8.fill(0);
        self.heads4.fill(-1);
        self.next4.fill(-1);
        self.prev4.fill(UNLINKED);
        self.node4.fill(0);
        self.heads2.fill(-1);
        self.next2.fill(-1);
        self.prev2.fill(UNLINKED);
        self.node2.fill(0);
    }
}

// BUILD_BUG_ON(sizeof(*p) > SW842_MEM_COMPRESS) (lib/842/842_compress.c).
const _: () = assert!(core::mem::size_of::<Workspace>() <= SW842_MEM_COMPRESS);
// The callers kmalloc() the workspace, which is at least
// ARCH_KMALLOC_MINALIGN (8) aligned; no field here needs more.
const _: () = assert!(core::mem::align_of::<Workspace>() <= 8);

/// The running compression state, mirroring struct sw842_param plus the
/// cursor fields the C code advances through the pointers.
struct P<'a> {
    input: &'a [u8],
    /// p->in - p->instart: byte offset of the current 8-byte block.
    pos: usize,
    /// p->ilen: input bytes not yet consumed by the 8-byte loop.
    ilen: usize,
    out: &'a mut [u8],
    cap: usize,
    /// p->olen: output bytes still available.
    olen: u64,
    /// p->bit: bits already used in the current output byte.
    bit: u8,
    ws: &'a mut Workspace,
    index8: i32,
    index4: [i32; 2],
    index2: [i32; 4],
}

impl P<'_> {
    /// p->out - (start of the output buffer).
    #[inline]
    fn off(&self) -> usize {
        self.cap - self.olen as usize
    }
}

/// get_input_data() (lib/842/842_compress.c:109): big-endian read of b
/// bits at input offset o from the current block.
fn get_input_data(p: &P<'_>, o: usize, b: u8) -> u64 {
    let d = &p.input[p.pos + o..];
    match b {
        64 => u64::from_be_bytes(d[..8].try_into().unwrap()),
        32 => u32::from_be_bytes(d[..4].try_into().unwrap()) as u64,
        _ => u16::from_be_bytes(d[..2].try_into().unwrap()) as u64,
    }
}

/// add_bits() (lib/842/842_compress.c:167).  d holds the n-bit value in
/// its low bits; the bits are emitted MSB-first at the cursor.  The wider
/// stores cover the partial byte plus the new bits, and the cursor advance
/// accounts only for the fully-consumed bytes, exactly like the C code;
/// the split-to-fit paths in the C function are what keep the wide stores
/// inside the remaining output.
fn add_bits(p: &mut P<'_>, d: u64, n: u8) -> Result<(), c_int> {
    let b = p.bit;
    let bits = u32::from(b) + u32::from(n);
    // round_up(bits, 8) - bits.
    let s = bits.wrapping_neg() & 7;

    if n > 64 {
        return Err(EINVAL);
    }
    if bits > 64 {
        return split_add_bits(p, d, n, 32);
    } else if p.olen < 8 && bits > 32 && bits <= 56 {
        return split_add_bits(p, d, n, 16);
    } else if p.olen < 4 && bits > 16 && bits <= 24 {
        return split_add_bits(p, d, n, 8);
    }

    if u64::from((bits + 7) / 8) > p.olen {
        return Err(ENOSPC);
    }

    let off = p.off();
    let o = p.out[off] & BMASK[b as usize];
    let d = d << s;
    match bits {
        0..=8 => p.out[off] = o | d as u8,
        9..=16 => {
            p.out[off..off + 2].copy_from_slice(&(((o as u16) << 8) | d as u16).to_be_bytes())
        }
        17..=24 => p.out[off..off + 4]
            .copy_from_slice(&(((o as u32) << 24) | (d as u32) << 8).to_be_bytes()),
        25..=32 => {
            p.out[off..off + 4].copy_from_slice(&(((o as u32) << 24) | d as u32).to_be_bytes())
        }
        33..=40 => {
            p.out[off..off + 8].copy_from_slice(&(((o as u64) << 56) | d << 24).to_be_bytes())
        }
        41..=48 => {
            p.out[off..off + 8].copy_from_slice(&(((o as u64) << 56) | d << 16).to_be_bytes())
        }
        49..=56 => {
            p.out[off..off + 8].copy_from_slice(&(((o as u64) << 56) | d << 8).to_be_bytes())
        }
        _ => p.out[off..off + 8].copy_from_slice(&(((o as u64) << 56) | d).to_be_bytes()),
    }

    p.bit += n;
    if p.bit > 7 {
        p.olen -= u64::from(p.bit / 8);
        p.bit %= 8;
    }
    Ok(())
}

/// __split_add_bits() (lib/842/842_compress.c:154).
fn split_add_bits(p: &mut P<'_>, d: u64, n: u8, s: u8) -> Result<(), c_int> {
    if n <= s {
        return Err(EINVAL);
    }
    add_bits(p, d >> s, n - s)?;
    // GENMASK_ULL(s - 1, 0).
    add_bits(p, d & ((1u64 << s) - 1), s)
}

/// add_template() (lib/842/842_compress.c:222).  The invalid-shape
/// branches are unreachable with the fixed COMP_OPS table but they keep
/// the exact C control flow, including which of them still write bits
/// before failing.
fn add_template(p: &mut P<'_>, c: usize) -> Result<(), c_int> {
    if c >= OPS_MAX {
        return Err(EINVAL);
    }
    let t = COMP_OPS[c];
    let mut b: i32 = 0;
    let mut inv = false;
    add_bits(p, u64::from(t[4]), OP_BITS)?;
    for i in 0..4 {
        let mut ret = Ok(());
        match t[i] & OP_AMOUNT {
            OP_AMOUNT_8 => {
                if b != 0 {
                    inv = true;
                } else if t[i] & OP_ACTION_INDEX != 0 {
                    ret = add_bits(p, p.index8 as u64, I8_BITS);
                } else if t[i] & OP_ACTION_DATA != 0 {
                    ret = add_bits(p, p.ws.data8, 64);
                } else {
                    inv = true;
                }
            }
            OP_AMOUNT_4 => {
                if b == 2 && t[i] & OP_ACTION_DATA != 0 {
                    // The unaligned 4-byte datum at offset 2
                    // (get_input_data(p, 2, 32) in the C code).
                    ret = add_bits(p, get_input_data(p, 2, 32), 32);
                } else if b != 0 && b != 4 {
                    inv = true;
                } else if t[i] & OP_ACTION_INDEX != 0 {
                    ret = add_bits(p, p.index4[(b >> 2) as usize] as u64, I4_BITS);
                } else if t[i] & OP_ACTION_DATA != 0 {
                    ret = add_bits(p, u64::from(p.ws.data4[(b >> 2) as usize]), 32);
                } else {
                    inv = true;
                }
            }
            OP_AMOUNT_2 => {
                if b != 0 && b != 2 && b != 4 && b != 6 {
                    inv = true;
                }
                if t[i] & OP_ACTION_INDEX != 0 {
                    ret = add_bits(p, p.index2[(b >> 1) as usize] as u64, I2_BITS);
                } else if t[i] & OP_ACTION_DATA != 0 {
                    ret = add_bits(p, u64::from(p.ws.data2[(b >> 1) as usize]), 16);
                } else {
                    inv = true;
                }
            }
            OP_AMOUNT_0 => {
                inv = b != 8 || t[i] & OP_ACTION_NOOP == 0;
            }
            _ => inv = true,
        }
        ret?;
        if inv {
            // The C code prints pr_err() here; the Rust port only keeps
            // the return code.
            return Err(EINVAL);
        }
        b += i32::from(t[i] & OP_AMOUNT);
    }
    if b != 8 {
        return Err(EINVAL);
    }
    // The C code increments the debugfs template counters here when
    // sw842_template_counts is set; the Rust port skips that
    // instrumentation (module-level deviation note).
    Ok(())
}

/// add_repeat_template() (lib/842/842_compress.c:305).  The repeat
/// parameter is 0-based.
fn add_repeat_template(p: &mut P<'_>, r: u8) -> Result<(), c_int> {
    if r == 0 {
        return Err(EINVAL);
    }
    let r = r - 1;
    if r > REPEAT_BITS_MAX {
        return Err(EINVAL);
    }
    add_bits(p, u64::from(OP_REPEAT), OP_BITS)?;
    add_bits(p, u64::from(r), REPEAT_BITS)?;
    Ok(())
}

/// add_short_data_template() (lib/842/842_compress.c:327).
fn add_short_data_template(p: &mut P<'_>, b: u8) -> Result<(), c_int> {
    if b == 0 || b > SHORT_DATA_BITS_MAX {
        return Err(EINVAL);
    }
    add_bits(p, u64::from(OP_SHORT_DATA), OP_BITS)?;
    add_bits(p, u64::from(b), SHORT_DATA_BITS)?;
    for i in 0..b as usize {
        add_bits(p, u64::from(p.input[p.pos + i]), 8)?;
    }
    Ok(())
}

/// add_zeros_template() (lib/842/842_compress.c:354).
fn add_zeros_template(p: &mut P<'_>) -> Result<(), c_int> {
    add_bits(p, u64::from(OP_ZEROS), OP_BITS)
}

/// add_end_template() (lib/842/842_compress.c:367).
fn add_end_template(p: &mut P<'_>) -> Result<(), c_int> {
    add_bits(p, u64::from(OP_END), OP_BITS)
}

/// find_index() for the 8-byte table (lib/842/842_compress.c:122): the
/// first slot in the bucket chain whose data equals the key wins, and the
/// chain is ordered most-recently-added first because hlist_add_head()
/// prepends.
fn find_index8(p: &mut P<'_>) -> bool {
    p.index8 = INDEX_NOT_FOUND;
    let bucket = hash_64(p.ws.data8, SW842_HASHTABLE8_BITS) as usize;
    let mut cur = p.ws.heads8[bucket];
    while cur != -1 {
        if p.ws.node8[cur as usize] == p.ws.data8 {
            p.index8 = cur;
            break;
        }
        cur = p.ws.next8[cur as usize];
    }
    p.index8 >= 0
}

/// check_index() for the 8-byte table (lib/842/842_compress.c:134): the
/// per-process_next() cache of the lookup result.
fn check_index8(p: &mut P<'_>) -> bool {
    if p.index8 == INDEX_NOT_CHECKED {
        find_index8(p)
    } else {
        p.index8 >= 0
    }
}

/// find_index() for the 4-byte table, slot n of the current block.
fn find_index4(p: &mut P<'_>, n: usize) -> bool {
    p.index4[n] = INDEX_NOT_FOUND;
    let bucket = hash_32(p.ws.data4[n], SW842_HASHTABLE4_BITS) as usize;
    let mut cur = p.ws.heads4[bucket];
    while cur != -1 {
        if p.ws.node4[cur as usize] == p.ws.data4[n] {
            p.index4[n] = cur;
            break;
        }
        cur = p.ws.next4[cur as usize];
    }
    p.index4[n] >= 0
}

fn check_index4(p: &mut P<'_>, n: usize) -> bool {
    if p.index4[n] == INDEX_NOT_CHECKED {
        find_index4(p, n)
    } else {
        p.index4[n] >= 0
    }
}

/// find_index() for the 2-byte table, slot n of the current block.
fn find_index2(p: &mut P<'_>, n: usize) -> bool {
    p.index2[n] = INDEX_NOT_FOUND;
    let bucket = hash_32(u32::from(p.ws.data2[n]), SW842_HASHTABLE2_BITS) as usize;
    let mut cur = p.ws.heads2[bucket];
    while cur != -1 {
        if p.ws.node2[cur as usize] == p.ws.data2[n] {
            p.index2[n] = cur;
            break;
        }
        cur = p.ws.next2[cur as usize];
    }
    p.index2[n] >= 0
}

fn check_index2(p: &mut P<'_>, n: usize) -> bool {
    if p.index2[n] == INDEX_NOT_CHECKED {
        find_index2(p, n)
    } else {
        p.index2[n] >= 0
    }
}

/// check_template() (lib/842/842_compress.c:380).
fn check_template(p: &mut P<'_>, c: usize) -> bool {
    let t = &COMP_OPS[c];
    let mut b: i32 = 0;
    for i in 0..4 {
        if t[i] & OP_ACTION_INDEX != 0 {
            let m = match t[i] & OP_AMOUNT {
                OP_AMOUNT_2 => check_index2(p, (b >> 1) as usize),
                OP_AMOUNT_4 => check_index4(p, (b >> 2) as usize),
                OP_AMOUNT_8 => check_index8(p),
                _ => return false,
            };
            if !m {
                return false;
            }
        }
        b += i32::from(t[i] & OP_AMOUNT);
    }
    true
}

/// get_next_data() (lib/842/842_compress.c:408): big-endian reads of the
/// current 8-byte block at every granularity.
fn get_next_data(p: &mut P<'_>) {
    p.ws.data8 = get_input_data(p, 0, 64);
    p.ws.data4[0] = get_input_data(p, 0, 32) as u32;
    p.ws.data4[1] = get_input_data(p, 4, 32) as u32;
    p.ws.data2[0] = get_input_data(p, 0, 16) as u16;
    p.ws.data2[1] = get_input_data(p, 2, 16) as u16;
    p.ws.data2[2] = get_input_data(p, 4, 16) as u16;
    p.ws.data2[3] = get_input_data(p, 6, 16) as u16;
}

/// replace_hash() for the 8-byte table (lib/842/842_compress.c:139).
/// hash_del() is hlist_del_init(), a no-op for an unlinked node, and
/// hash_add() prepends, so the chain order is most-recently-added first.
fn replace8(ws: &mut Workspace, slot: usize) {
    if ws.prev8[slot] != UNLINKED {
        let bucket = hash_64(ws.node8[slot], SW842_HASHTABLE8_BITS) as usize;
        if ws.prev8[slot] == HEAD {
            ws.heads8[bucket] = ws.next8[slot];
        } else {
            ws.next8[ws.prev8[slot] as usize] = ws.next8[slot];
        }
        if ws.next8[slot] != -1 {
            ws.prev8[ws.next8[slot] as usize] = ws.prev8[slot];
        }
    }
    ws.node8[slot] = ws.data8;
    let bucket = hash_64(ws.data8, SW842_HASHTABLE8_BITS) as usize;
    ws.prev8[slot] = HEAD;
    ws.next8[slot] = ws.heads8[bucket];
    if ws.heads8[bucket] != -1 {
        ws.prev8[ws.heads8[bucket] as usize] = slot as i32;
    }
    ws.heads8[bucket] = slot as i32;
}

/// replace_hash() for the 4-byte table, datum d of the current block.
fn replace4(ws: &mut Workspace, slot: usize, d: usize) {
    let slot = slot + d;
    if ws.prev4[slot] != UNLINKED {
        let bucket = hash_32(ws.node4[slot], SW842_HASHTABLE4_BITS) as usize;
        if ws.prev4[slot] == HEAD {
            ws.heads4[bucket] = ws.next4[slot];
        } else {
            ws.next4[ws.prev4[slot] as usize] = ws.next4[slot];
        }
        if ws.next4[slot] != -1 {
            ws.prev4[ws.next4[slot] as usize] = ws.prev4[slot];
        }
    }
    ws.node4[slot] = ws.data4[d];
    let bucket = hash_32(ws.data4[d], SW842_HASHTABLE4_BITS) as usize;
    ws.prev4[slot] = HEAD;
    ws.next4[slot] = ws.heads4[bucket];
    if ws.heads4[bucket] != -1 {
        ws.prev4[ws.heads4[bucket] as usize] = slot as i32;
    }
    ws.heads4[bucket] = slot as i32;
}

/// replace_hash() for the 2-byte table, datum d of the current block.
fn replace2(ws: &mut Workspace, slot: usize, d: usize) {
    let slot = slot + d;
    if ws.prev2[slot] != UNLINKED {
        let bucket = hash_32(u32::from(ws.node2[slot]), SW842_HASHTABLE2_BITS) as usize;
        if ws.prev2[slot] == HEAD {
            ws.heads2[bucket] = ws.next2[slot];
        } else {
            ws.next2[ws.prev2[slot] as usize] = ws.next2[slot];
        }
        if ws.next2[slot] != -1 {
            ws.prev2[ws.next2[slot] as usize] = ws.prev2[slot];
        }
    }
    ws.node2[slot] = ws.data2[d];
    let bucket = hash_32(u32::from(ws.data2[d]), SW842_HASHTABLE2_BITS) as usize;
    ws.prev2[slot] = HEAD;
    ws.next2[slot] = ws.heads2[bucket];
    if ws.heads2[bucket] != -1 {
        ws.prev2[ws.heads2[bucket] as usize] = slot as i32;
    }
    ws.heads2[bucket] = slot as i32;
}

/// update_hashtables() (lib/842/842_compress.c:423): every table gets the
/// current block's data at its next ring slot.
fn update_hashtables(p: &mut P<'_>) {
    let n8 = (p.pos >> 3) % (1 << I8_BITS);
    let n4 = (p.pos >> 2) % (1 << I4_BITS);
    let n2 = (p.pos >> 1) % (1 << I2_BITS);
    let ws = &mut *p.ws;
    replace8(ws, n8);
    replace4(ws, n4, 0);
    replace4(ws, n4, 1);
    replace2(ws, n2, 0);
    replace2(ws, n2, 1);
    replace2(ws, n2, 2);
    replace2(ws, n2, 3);
}

/// process_next() (lib/842/842_compress.c:442): the first template whose
/// index lookups all hit wins; the last row of the table is the fallback.
fn process_next(p: &mut P<'_>) -> Result<(), c_int> {
    p.index8 = INDEX_NOT_CHECKED;
    p.index4 = [INDEX_NOT_CHECKED; 2];
    p.index2 = [INDEX_NOT_CHECKED; 4];
    let mut i = 0;
    while i < OPS_MAX - 1 {
        if check_template(p, i) {
            break;
        }
        i += 1;
    }
    add_template(p, i)
}

/// sw842_compress() (lib/842/842_compress.c:477), minus the module
/// plumbing.  Returns the number of output bytes written.
fn run(input: &[u8], out: &mut [u8], ws: &mut Workspace, strict: bool) -> Result<u32, c_int> {
    ws.init();
    let cap = out.len();
    let mut p = P {
        input,
        pos: 0,
        ilen: input.len(),
        out,
        cap,
        olen: cap as u64,
        bit: 0,
        ws,
        index8: 0,
        index4: [0; 2],
        index2: [0; 4],
    };

    if strict && (p.ilen % 8 != 0) {
        // The C code prints pr_err() first; the Rust port only keeps the
        // return code.
        return Err(EINVAL);
    }

    // The initial last must not match the first block; the comparison only
    // ever sees two native-endian reads of the same endianness, and every
    // Rust-capable target is little-endian.
    if p.ilen >= 8 {
        let mut last = !u64::from_le_bytes(p.input[0..8].try_into().unwrap());
        let mut repeat_count: u8 = 0;
        while p.ilen > 7 {
            let next = u64::from_le_bytes(p.input[p.pos..p.pos + 8].try_into().unwrap());
            get_next_data(&mut p);

            if next == last {
                repeat_count += 1;
                if repeat_count <= REPEAT_BITS_MAX {
                    last = next;
                    update_hashtables(&mut p);
                    p.pos += 8;
                    p.ilen -= 8;
                    continue;
                }
            }
            if repeat_count != 0 {
                add_repeat_template(&mut p, repeat_count)?;
                repeat_count = 0;
                if next == last {
                    // Reached the maximum repeat bits.
                    last = next;
                    update_hashtables(&mut p);
                    p.pos += 8;
                    p.ilen -= 8;
                    continue;
                }
            }
            if next == 0 {
                add_zeros_template(&mut p)?;
            } else {
                process_next(&mut p)?;
            }

            last = next;
            update_hashtables(&mut p);
            p.pos += 8;
            p.ilen -= 8;
        }
        if repeat_count != 0 {
            add_repeat_template(&mut p, repeat_count)?;
        }
    }

    if p.ilen > 0 {
        let rem = p.ilen as u8;
        add_short_data_template(&mut p, rem)?;
        p.pos += p.ilen;
        p.ilen = 0;
    }

    add_end_template(&mut p)?;

    // crc32_be(0, in, ilen) over the whole input, big-endian CRC-32.
    let crc = crc32_be_base(0, input);
    add_bits(&mut p, u64::from(crc), CRC_BITS)?;

    if p.bit != 0 {
        p.olen -= 1;
        p.bit = 0;
    }

    let total = cap as u64;
    let pad = (8 - ((total - p.olen) % 8)) % 8;
    if pad != 0 {
        if pad > p.olen {
            return Err(ENOSPC);
        }
        let off = p.off();
        p.out[off..off + pad as usize].fill(0);
        p.olen -= pad;
    }

    if total - p.olen > u64::from(u32::MAX) {
        return Err(ENOSPC);
    }

    Ok((total - p.olen) as u32)
}

/// sw842_compress(), C ABI entry point.
///
/// # Safety
///
/// src must be valid for srclen bytes and dst for *dstlen bytes; wmem must
/// point at SW842_MEM_COMPRESS writable bytes, the workspace the callers
/// in crypto/842.c and drivers/block/zram/backend_842.c allocate with
/// kmalloc().  On return *dstlen holds the number of output bytes written,
/// or 0 on error, like the C implementation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sw842_compress_rs(
    src: *const u8,
    srclen: u32,
    dst: *mut u8,
    dstlen: *mut u32,
    wmem: *mut c_void,
    strict: bool,
) -> c_int {
    // SAFETY: per the contract of sw842_compress_rs().
    unsafe {
        let input = core::slice::from_raw_parts(src, srclen as usize);
        let cap = *dstlen as usize;
        let out = core::slice::from_raw_parts_mut(dst, cap);
        *dstlen = 0;
        let ws = &mut *wmem.cast::<Workspace>();
        match run(input, out, ws, strict) {
            Ok(n) => {
                *dstlen = n;
                0
            }
            Err(e) => e,
        }
    }
}
