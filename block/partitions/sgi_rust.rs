// SPDX-License-Identifier: GPL-2.0
//! SGI disk label partition parser.
//
// The rules mirror block/partitions/sgi.c one for one. Field offsets come from
// struct sgi_disklabel in sgi.c, which fills exactly one 512-byte sector, so
// the parser only ever reads sector 0.

use core::ffi::c_void;

/// Bytes of one logical sector used by the SGI label format.
pub const SECTOR_LEN: usize = 512;

/// Magic that marks an SGI disk label (SGI_LABEL_MAGIC in sgi.c).
const SGI_LABEL_MAGIC: u32 = 0x0be5a941;

/// Partition type that marks a Linux autodetect RAID member (sgi.c).
const LINUX_RAID_PARTITION: u32 = 0xfd;

/// Number of partition slots in an SGI label.
const SGI_PARTITIONS: usize = 16;

/// struct sgi_disklabel is exactly 512 bytes, so the checksum walks the whole
/// sector in 32-bit words.
const CSUM_WORDS: usize = SECTOR_LEN / 4;

// struct sgi_disklabel field offsets (all fields big endian, from sgi.c).
const MAGIC_OFF: usize = 0;
const PARTITION_OFF: usize = 312;
const PARTITION_LEN: usize = 12;

/// ADDPART_FLAG_RAID from block/blk.h.
pub const ADDPART_FLAG_RAID: i32 = 1;

/// One partition as the caller wants it. The number is the slot index (1..16),
/// matching the slot value sgi.c hands to put_partition().
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// Slot index (1..16) in the SGI label.
    pub number: i32,
    /// First block of the partition.
    pub from: u64,
    /// Size in blocks.
    pub size: u64,
    /// ADDPART_FLAG_* bits.
    pub flags: i32,
}

/// Sector source, same contract as the MS-DOS parser's reader.
pub trait SectorReader {
    /// Returns the 512-byte sector at `sector`, or None on I/O error.
    fn read(&mut self, sector: u64) -> Option<&[u8]>;
}

/// Collects entries in label order; the caller decides how to store them.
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

fn be32(s: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([s[off], s[off + 1], s[off + 2], s[off + 3]])
}

/// Parses an SGI disk label.
///
/// Returns 1 when sector 0 carries an SGI label we own, 0 when it does not
/// (caller tries the next parser), -1 when sector 0 could not be read, and -2
/// when the label checksum is bad (caller reports the corruption and tries the
/// next parser), mirroring sgi_partition()'s return values.
pub fn parse<R: SectorReader>(rd: &mut R, w: &mut Writer<'_>) -> i32 {
    let mut sec0 = [0u8; SECTOR_LEN];
    match rd.read(0) {
        Some(d) => sec0.copy_from_slice(d),
        None => return -1,
    }
    let data: &[u8] = &sec0;

    if be32(data, MAGIC_OFF) != SGI_LABEL_MAGIC {
        return 0;
    }

    let mut csum: u32 = 0;
    for i in 0..CSUM_WORDS {
        csum = csum.wrapping_add(be32(data, i * 4));
    }
    if csum != 0 {
        return -2;
    }

    for i in 0..SGI_PARTITIONS {
        let off = PARTITION_OFF + i * PARTITION_LEN;
        let blocks = be32(data, off);
        let start = be32(data, off + 4);
        let ty = be32(data, off + 8);
        if blocks == 0 {
            continue;
        }
        let flags = if ty == LINUX_RAID_PARTITION {
            ADDPART_FLAG_RAID
        } else {
            0
        };
        w.push(Entry {
            number: (i + 1) as i32,
            from: start as u64,
            size: blocks as u64,
            flags,
        });
    }
    1
}

// --- FFI glue -------------------------------------------------------------
//
// The kernel keeps its own state type (parsed_partitions) and sector cache, so
// both are reached through callbacks, exactly like the MS-DOS parser. Keeping
// this boundary small is what lets the parser above be tested byte-for-byte
// from userspace.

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
pub unsafe extern "C" fn rust_sgi_parse(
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
    let ret = parse(&mut rd, &mut w);
    unsafe { *out_len = w.len() };
    if w.is_full() {
        return -3;
    }
    ret
}
