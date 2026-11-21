// SPDX-License-Identifier: GPL-2.0
//! Atari partition table parser.
//!
//! The rules mirror block/partitions/atari.c one for one; comments here only
//! record why a rule exists or where behaviour is subtle. Field offsets come
//! from struct rootsector and struct partition_info (block/partitions/atari.h);
//! the constants below sit next to the layout they describe instead of being
//! copied around.

use core::ffi::c_void;

/// Bytes of one logical sector used by the AHDI/ICD format. atari.c only
/// accepts disks with 512-byte logical blocks, so the parser reads raw
/// 512-byte units and never scales offsets.
pub const SECTOR_LEN: usize = 512;

// struct rootsector field offsets (atari.h, packed, exactly 512 bytes).
const ICDPART_OFF: usize = 0x156;
const ICDPART_COUNT: usize = 8;
const PART_OFF: usize = 454;

// struct partition_info field offsets (atari.h, packed, 12 bytes).
const PART_LEN: usize = 12;
const FLG_OFF: usize = 0;
const ID_OFF: usize = 1;
const ST_OFF: usize = 4;
const SIZ_OFF: usize = 8;

// Event kinds the shim replays; atari_rust.h carries the C-side twins with
// the same numbers, keep both in sync.

/// A put_partition() event; number/from/size carry the partition geometry.
pub const KIND_PART: u8 = 0;
/// The " AHDI" pp_buf marker.
pub const KIND_MARK_AHDI: u8 = 1;
/// The " XGM<" pp_buf marker opening an extended chain.
pub const KIND_MARK_XGM_OPEN: u8 = 2;
/// The " >" pp_buf marker closing an extended or ICD chain.
pub const KIND_MARK_CLOSE: u8 = 3;
/// The " ICD<" pp_buf marker opening the ICD block.
pub const KIND_MARK_ICD_OPEN: u8 = 4;
/// The trailing "\n" pp_buf marker.
pub const KIND_MARK_NEWLINE: u8 = 5;
/// The " block %ld read failed" diagnostic; `from` is the failing sector.
pub const KIND_LOG_READ_FAIL: u8 = 6;
/// The "First sub-partition ... not valid" diagnostic.
pub const KIND_LOG_BAD_FIRST: u8 = 7;
/// The "ID of extended partition is not XGM" diagnostic.
pub const KIND_LOG_BAD_ID: u8 = 8;
/// The "Maximum number of partitions reached" diagnostic.
pub const KIND_LOG_MAX: u8 = 9;

/// Upper bound on marker and diagnostic events beyond the slot-bounded
/// partition entries. The exact maximum is 14: the AHDI marker, 4 XGM walks
/// with one open, one close and at most one diagnostic each (a read failure
/// ends the parse instead), and the trailing newline; the ICD open/close
/// pair replaces any XGM walk because the two schemes are mutually
/// exclusive. The slack stays at 16 with headroom. The shim sizes its
/// buffer by limit + this bound.
pub const EVENT_SLACK: usize = 16;

/// One event as the scanner produces it. Partition entries carry the slot
/// index (1..) and geometry; markers and diagnostics carry the kind only,
/// except KIND_LOG_READ_FAIL which reports the sector that could not be
/// read in `from`, mirroring the partsect value atari.c prints.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// Slot index (1..) for partitions; 0 for markers and diagnostics.
    pub number: i32,
    /// First sector of the partition, or the failing partsect for
    /// KIND_LOG_READ_FAIL.
    pub from: u64,
    /// Length in sectors.
    pub size: u64,
    /// Event kind, one of KIND_*.
    pub kind: u8,
}

/// Sector source. Implementations may cache; the parser requires the returned
/// slice to be exactly SECTOR_LEN bytes.
pub trait SectorReader {
    /// Returns the 512-byte sector at `sector`, or None on I/O error.
    fn read(&mut self, sector: u64) -> Option<&[u8]>;
}

/// Collects events in scan order; the caller decides how to store them.
pub struct Writer<'a> {
    buf: &'a mut [Entry],
    len: usize,
    full: bool,
}

impl<'a> Writer<'a> {
    /// Creates a writer over a caller-owned buffer.
    pub fn new(buf: &'a mut [Entry]) -> Self {
        Self {
            buf,
            len: 0,
            full: false,
        }
    }

    /// Number of events written so far.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when an event had to be dropped; the caller must treat the parse
    /// as failed rather than silently losing partitions.
    pub fn is_full(&self) -> bool {
        self.full
    }

    /// Appends one event, flagging overflow if the caller's buffer is full.
    fn push(&mut self, e: Entry) {
        if self.len < self.buf.len() {
            self.buf[self.len] = e;
            self.len += 1;
        } else {
            self.full = true;
        }
    }
}

fn be32(s: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([s[off], s[off + 1], s[off + 2], s[off + 3]])
}

fn is_alnum(b: u8) -> bool {
    // include/linux/ctype.h isalnum() casts to unsigned char and looks up the
    // lib/ctype.c table, which marks ASCII alphanumerics plus the Latin-1
    // letters 0xc0-0xd6, 0xd8-0xf6 and 0xf8-0xff. Bytes 0x80-0xbf are 0.
    b.is_ascii_alphanumeric()
        || (0xc0..=0xd6).contains(&b)
        || (0xd8..=0xf6).contains(&b)
        || (0xf8..=0xff).contains(&b)
}

fn valid_partition(pi: &[u8], hd_size: u32) -> bool {
    // VALID_PARTITION in atari.c. The two be32_to_cpu() values add in u32
    // arithmetic in C, so the start + size comparison wraps at 32 bits.
    pi[FLG_OFF] & 1 != 0
        && is_alnum(pi[ID_OFF])
        && is_alnum(pi[ID_OFF + 1])
        && is_alnum(pi[ID_OFF + 2])
        && be32(pi, ST_OFF) <= hd_size
        && be32(pi, ST_OFF).wrapping_add(be32(pi, SIZ_OFF)) <= hd_size
}

fn ok_id(id: &[u8]) -> bool {
    // OK_id() in atari.c.
    id == b"GEM" || id == b"BGM" || id == b"LNX" || id == b"SWP" || id == b"RAW"
}

fn part(s: &[u8], i: usize) -> &[u8] {
    let off = PART_OFF + i * PART_LEN;
    &s[off..off + PART_LEN]
}

fn icdpart(s: &[u8], i: usize) -> &[u8] {
    let off = ICDPART_OFF + i * PART_LEN;
    &s[off..off + PART_LEN]
}

fn push_mark(w: &mut Writer<'_>, kind: u8) {
    w.push(Entry {
        number: 0,
        from: 0,
        size: 0,
        kind,
    });
}

fn push_part(w: &mut Writer<'_>, slot: i32, from: u64, size: u64) {
    w.push(Entry {
        number: slot,
        from,
        size,
        kind: KIND_PART,
    });
}

/// Parses an Atari rootsector.
///
/// capacity is get_capacity() of the disk; atari.c assigns it to a u32
/// before comparing, so the truncation is reproduced here. Returns 1 when
/// sector 0 is an Atari table we own, 0 when it is not, and -1 when a
/// sector could not be read, mirroring atari_partition()'s return values.
/// The 512-byte logical block size gate lives in the shim because it needs
/// the queue, exactly like the scale factor does for the MS-DOS parser.
pub fn parse<R: SectorReader>(rd: &mut R, capacity: u64, limit: i32, w: &mut Writer<'_>) -> i32 {
    let hd_size = capacity as u32;

    // Copy sector 0 so the borrow of the reader ends before the extended
    // chain walk, which needs the reader again.
    let mut sec0 = [0u8; SECTOR_LEN];
    match rd.read(0) {
        Some(d) => sec0.copy_from_slice(d),
        None => return -1,
    }
    let data: &[u8] = &sec0;

    let mut valid = false;
    for i in 0..4 {
        if valid_partition(part(data, i), hd_size) {
            valid = true;
            break;
        }
    }
    if !valid {
        return 0;
    }

    push_mark(w, KIND_MARK_AHDI);

    let mut slot: i32 = 1;
    let mut part_fmt = false;
    for i in 0..4 {
        if slot >= limit {
            break;
        }
        let pi = part(data, i);
        if pi[FLG_OFF] & 1 != 0 {
            if pi[ID_OFF..ID_OFF + 3] == *b"XGM" {
                part_fmt = true;
                push_mark(w, KIND_MARK_XGM_OPEN);
                let extensect = be32(pi, ST_OFF);
                let mut partsect = extensect as u64;
                let mut xbuf = [0u8; SECTOR_LEN];
                loop {
                    match rd.read(partsect) {
                        Some(d) => xbuf.copy_from_slice(d),
                        None => {
                            w.push(Entry {
                                number: 0,
                                from: partsect,
                                size: 0,
                                kind: KIND_LOG_READ_FAIL,
                            });
                            return -1;
                        }
                    }
                    let xrs: &[u8] = &xbuf;
                    let xp0 = part(xrs, 0);
                    if xp0[FLG_OFF] & 1 == 0 {
                        push_mark(w, KIND_LOG_BAD_FIRST);
                        break;
                    }
                    // atari.c adds in ulong width here, so the sum wraps at
                    // 32 bits on ILP32 and not at all on LP64; usize mirrors
                    // ulong on both ABIs.
                    push_part(
                        w,
                        slot,
                        (partsect as usize).wrapping_add(be32(xp0, ST_OFF) as usize) as u64,
                        be32(xp0, SIZ_OFF) as u64,
                    );
                    let xp1 = part(xrs, 1);
                    if xp1[FLG_OFF] & 1 == 0 {
                        break;
                    }
                    if xp1[ID_OFF..ID_OFF + 3] != *b"XGM" {
                        push_mark(w, KIND_LOG_BAD_ID);
                        break;
                    }
                    // atari.c adds two u32 values before widening to ulong,
                    // so the link addition wraps at 32 bits.
                    partsect = be32(xp1, ST_OFF).wrapping_add(extensect) as u64;
                    slot += 1;
                    if slot == limit {
                        push_mark(w, KIND_LOG_MAX);
                        break;
                    }
                }
                push_mark(w, KIND_MARK_CLOSE);
            } else {
                push_part(w, slot, be32(pi, ST_OFF) as u64, be32(pi, SIZ_OFF) as u64);
            }
        }
        slot += 1;
    }

    if !part_fmt {
        let p0 = icdpart(data, 0);
        if ok_id(&p0[ID_OFF..ID_OFF + 3]) {
            push_mark(w, KIND_MARK_ICD_OPEN);
            let mut i = 0;
            while i < ICDPART_COUNT && slot < limit {
                let p = icdpart(data, i);
                if p[FLG_OFF] & 1 != 0 && ok_id(&p[ID_OFF..ID_OFF + 3]) {
                    push_part(w, slot, be32(p, ST_OFF) as u64, be32(p, SIZ_OFF) as u64);
                }
                i += 1;
                slot += 1;
            }
            push_mark(w, KIND_MARK_CLOSE);
        }
    }

    push_mark(w, KIND_MARK_NEWLINE);
    1
}

// --- FFI glue -------------------------------------------------------------
//
// The kernel keeps its own state type (parsed_partitions) and sector cache,
// so both are reached through callbacks, exactly like the MS-DOS parser.
// Keeping this boundary small is what lets the parser above be tested
// byte-for-byte from userspace.

/// Reads one 512-byte sector into `out`; returns false on I/O error.
pub type ReadSectorFn = unsafe extern "C" fn(ctx: *mut c_void, sector: u64, out: *mut u8) -> bool;

struct CReader {
    ctx: *mut c_void,
    read: ReadSectorFn,
    buf: [u8; SECTOR_LEN],
}

impl SectorReader for CReader {
    fn read(&mut self, sector: u64) -> Option<&[u8]> {
        let ok = unsafe { (self.read)(self.ctx, sector, self.buf.as_mut_ptr()) };
        if ok {
            Some(&self.buf[..])
        } else {
            None
        }
    }
}

/// Entry point called from the C shim.
///
/// # Safety
/// ctx/read must stay valid for the duration of the call, out must point to
/// cap writable Entry slots, out_len must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_atari_parse(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    capacity: u64,
    limit: i32,
    out: *mut Entry,
    cap: i32,
    out_len: *mut usize,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
    // limit <= 0 is unreachable in-kernel (core.c sets state->limit to
    // DISK_MAX_PARTS); the guard is defensive only, like the msdos and osf
    // parsers.
    if out.is_null() || out_len.is_null() || cap <= 0 || limit <= 0 {
        return 0;
    }

    let mut rd = CReader {
        ctx,
        read,
        buf: [0; SECTOR_LEN],
    };
    // SAFETY: the caller guarantees out points to cap writable entries and
    // out_len is a valid pointer, per the function contract.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
    let mut w = Writer::new(out_slice);
    let ret = parse(&mut rd, capacity, limit, &mut w);
    unsafe { *out_len = w.len() };
    if w.is_full() {
        return -3;
    }
    ret
}
