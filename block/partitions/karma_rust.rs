// SPDX-License-Identifier: GPL-2.0
//! Rio Karma partition table parser.
//
// The rules mirror block/partitions/karma.c one for one; comments here only
// record why a rule exists or where behaviour is subtle. Field offsets come
// from the packed struct disklabel in karma.c; the constants below sit next
// to the layout they describe instead of being copied around.

use core::ffi::c_void;

/// Bytes of one logical sector used by the Karma format.
pub const SECTOR_LEN: usize = 512;

/// Offset of the little-endian label magic inside sector 0.
const MAGIC_OFF: usize = 510;

/// KARMA_LABEL_MAGIC from karma.c.
const LABEL_MAGIC: u16 = 0xAB56;

/// Offset of the first partition entry, after d_reserved[270].
const PART_OFF: usize = 270;

/// Size of one packed d_partition entry.
const PART_LEN: usize = 16;

/// Number of entries in d_partitions[2].
const NR_PARTS: usize = 2;

// struct d_partition field offsets (packed, 16 bytes per entry).
const PART_FSTYPE: usize = 4; // p_fstype, u8
const PART_OFFSET: usize = 8; // p_offset, __le32
const PART_SIZE: usize = 12; // p_size, __le32

/// p_fstype value of a Karma data partition (karma.c compares against 0x4d).
const FSTYPE_KARMA: u8 = 0x4d;

/// One partition as the scanner wants it. The number is the slot index (1..)
/// and is needed because the caller stores entries at exactly that index.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// Slot index (1-based), advancing per label entry even when skipped.
    pub number: i32,
    /// First sector of the partition.
    pub from: u64,
    /// Length in sectors.
    pub size: u64,
}

/// Sector source. Implementations may cache; the parser requires the returned
/// slice to be exactly SECTOR_LEN bytes.
pub trait SectorReader {
    /// Returns the 512-byte sector at `sector`, or None on I/O error.
    fn read(&mut self, sector: u64) -> Option<&[u8]>;
}

/// Collects entries in scan order; the caller decides how to store them.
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

    /// Number of entries written so far.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when an entry had to be dropped; the caller must treat the parse
    /// as failed rather than silently losing partitions.
    pub fn is_full(&self) -> bool {
        self.full
    }

    /// Appends one entry, dropping it if the caller's buffer is full.
    fn push(&mut self, e: Entry) {
        if self.len < self.buf.len() {
            self.buf[self.len] = e;
            self.len += 1;
        } else {
            self.full = true;
        }
    }
}

fn le16(s: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([s[off], s[off + 1]])
}

fn le32(s: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([s[off], s[off + 1], s[off + 2], s[off + 3]])
}

fn part<'a>(s: &'a [u8], i: usize) -> &'a [u8] {
    let off = PART_OFF + i * PART_LEN;
    &s[off..off + PART_LEN]
}

fn fstype(e: &[u8]) -> u8 {
    e[PART_FSTYPE]
}

fn offset(e: &[u8]) -> u64 {
    le32(e, PART_OFFSET) as u64
}

fn size(e: &[u8]) -> u64 {
    le32(e, PART_SIZE) as u64
}

/// Parses a Rio Karma disklabel.
///
/// Returns 1 when the sector is a Karma label we own, 0 when it is not (the
/// caller tries the next parser), -1 when sector 0 could not be read,
/// mirroring karma_partition()'s return values.
pub fn parse<R: SectorReader>(rd: &mut R, limit: i32, w: &mut Writer<'_>) -> i32 {
    // Copy sector 0 so the borrow of the reader ends before returning.
    let mut sec0 = [0u8; SECTOR_LEN];
    match rd.read(0) {
        Some(d) => sec0.copy_from_slice(d),
        None => return -1,
    }
    let data: &[u8] = &sec0;

    if le16(data, MAGIC_OFF) != LABEL_MAGIC {
        return 0;
    }

    // The slot counter advances even for entries that are skipped and stops
    // exactly when it hits the caller's limit, as karma.c does. limit is a
    // constant today (core.c sets nr = DISK_MAX_PARTS), so the break only
    // matters if a future caller shrinks it.
    let mut slot = 1;
    for i in 0..NR_PARTS {
        let e = part(data, i);
        if slot == limit {
            break;
        }
        if fstype(e) == FSTYPE_KARMA && size(e) != 0 {
            w.push(Entry {
                number: slot,
                from: offset(e),
                size: size(e),
            });
        }
        slot += 1;
    }

    1
}

// --- FFI glue -------------------------------------------------------------
//
// The kernel keeps its own state type (parsed_partitions) and sector cache, so
// both are reached through callbacks. Keeping this boundary small is what lets
// the parser above be tested byte-for-byte from userspace.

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
pub unsafe extern "C" fn rust_karma_parse(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    limit: i32,
    out: *mut Entry,
    cap: i32,
    out_len: *mut usize,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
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
    let ret = parse(&mut rd, limit, &mut w);
    unsafe { *out_len = w.len() };
    if w.is_full() {
        return -3;
    }
    ret
}
