// SPDX-License-Identifier: GPL-2.0
//! SYSV68 (Motorola Delta) partition table parser.
//
// Mirrors block/partitions/sysv68.c one for one; comments here only record
// why a rule exists or where the Rust side deliberately differs. Field
// offsets come from struct volumeid, struct dkconfig and struct slice in
// block/partitions/sysv68.c.

use core::ffi::c_void;

/// Bytes of one logical sector used by this format.
pub const SECTOR_LEN: usize = 512;

// struct dkblk0 (block/partitions/sysv68.c): the 256-byte volumeid carries
// the "MOTOROLA" tag at offset 248, the 256-byte dkconfig starts at offset
// 256 and holds the slice table block number and entry count.
const VID_MAC_OFF: usize = 248;
const IOS_SLCBLK_OFF: usize = 384;
const IOS_SLCCNT_OFF: usize = 388;

// struct slice is 8 bytes: nblocks and blkoff, both big-endian u32.
const SLICE_LEN: usize = 8;

/// One slice the caller must register with put_partition().
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// Slot number (1..limit) at which the caller stores the slice.
    pub number: i32,
    /// First sector of the slice.
    pub from: u64,
    /// Length in sectors.
    pub size: u64,
}

/// Sector source. Implementations may cache; the parser requires the
/// returned slice to be exactly SECTOR_LEN bytes.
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
    /// as failed rather than silently losing slices.
    pub fn is_full(&self) -> bool {
        self.full
    }

    fn push(&mut self, e: Entry) {
        if self.len < self.buf.len() {
            self.buf[self.len] = e;
            self.len += 1;
        } else {
            self.full = true;
        }
    }
}

fn be16(s: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([s[off], s[off + 1]])
}

fn be32(s: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([s[off], s[off + 1], s[off + 2], s[off + 3]])
}

/// Parses a SYSV68 disk label.
///
/// Returns 1 when the disk carries a label we own, 0 when it does not (the
/// caller tries the next parser), -1 when a sector could not be read,
/// mirroring sysv68_partition()'s return values. On success, `slices_out`
/// receives the slice count sysv68.c prints after the whole-disk entry has
/// been subtracted.
pub fn parse<R: SectorReader>(
    rd: &mut R,
    limit: i32,
    w: &mut Writer<'_>,
    slices_out: &mut i32,
) -> i32 {
    let mut sec0 = [0u8; SECTOR_LEN];
    match rd.read(0) {
        Some(d) => sec0.copy_from_slice(d),
        None => return -1,
    }
    if sec0[VID_MAC_OFF..VID_MAC_OFF + 8] != *b"MOTOROLA" {
        return 0;
    }

    let slices = be16(&sec0, IOS_SLCCNT_OFF) as i32;
    let table_block = be32(&sec0, IOS_SLCBLK_OFF) as u64;

    let mut tbl = [0u8; SECTOR_LEN];
    match rd.read(table_block) {
        Some(d) => tbl.copy_from_slice(d),
        None => return -1,
    }

    // sysv68.c decrements the count because the last slice is the whole
    // disk, and prints the decremented value.
    let slices = slices - 1;
    *slices_out = slices;

    // sysv68.c walks struct slice pointers without any bound, so a count
    // above SLICE_LEN entries per sector reads past the buffer. The Rust
    // side stops at the sector boundary instead (deliberate divergence).
    let mut slot: i32 = 1;
    for i in 0..slices {
        if i >= (SECTOR_LEN / SLICE_LEN) as i32 {
            break;
        }
        if slot == limit {
            break;
        }
        let off = (i as usize) * SLICE_LEN;
        let nblocks = be32(&tbl, off);
        if nblocks != 0 {
            w.push(Entry {
                number: slot,
                from: be32(&tbl, off + 4) as u64,
                size: nblocks as u64,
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
/// cap writable Entry slots, slices_out and out_len must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_sysv68_parse(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    limit: i32,
    out: *mut Entry,
    cap: i32,
    slices_out: *mut i32,
    out_len: *mut usize,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
    if out.is_null() || slices_out.is_null() || out_len.is_null() || cap <= 0 || limit <= 0 {
        return 0;
    }

    let mut rd = CReader {
        ctx,
        read,
        buf: [0; SECTOR_LEN],
    };
    // SAFETY: the caller guarantees out points to cap writable entries,
    // slices_out and out_len are valid pointers, per the function contract.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
    let mut w = Writer::new(out_slice);
    let ret = parse(&mut rd, limit, &mut w, unsafe { &mut *slices_out });
    unsafe { *out_len = w.len() };
    if w.is_full() {
        return -3;
    }
    ret
}
