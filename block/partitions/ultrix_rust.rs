// SPDX-License-Identifier: GPL-2.0
//! Ultrix partition table parser.
//
// The rules mirror block/partitions/ultrix.c one for one; comments here only
// record why a rule exists or where behaviour is subtle. The label layout
// comes from struct ultrix_disklabel, which ultrix.c declares locally inside
// the function, so the offsets are spelled out below and anchored back to the
// C source.

use core::ffi::c_void;

/// Bytes of one logical sector. Both sides always read 512-byte units.
pub const SECTOR_LEN: usize = 512;

/// Size of struct ultrix_disklabel (block/partitions/ultrix.c): s32 pt_magic,
/// s32 pt_valid, then 8 x (s32 pi_nblocks, u32 pi_blkoff). It picks both the
/// sector to read and the offset of the label inside that sector's buffer.
const LABEL_SIZE: usize = 72;
/// Sector holding the label: (16384 - sizeof(label)) / 512 = 31, the same
/// integer division ultrix.c performs.
const LABEL_SECTOR: u64 = (16384u64 - LABEL_SIZE as u64) / (SECTOR_LEN as u64);
/// The label sits at the end of the sector buffer: 512 - 72 = 440.
const LABEL_OFF: usize = SECTOR_LEN - LABEL_SIZE;

// Field offsets inside struct ultrix_disklabel (block/partitions/ultrix.c).
const MAGIC_OFF: usize = 0;
const VALID_OFF: usize = 4;
const PART_BASE: usize = 8;
const PART_LEN: usize = 8; // s32 pi_nblocks, then u32 pi_blkoff
const NBLOCKS_OFF: usize = 0;
const BLKOFF_OFF: usize = 4;
const MAX_PARTITIONS: usize = 8;

/// #define PT_MAGIC 0x032957 (block/partitions/ultrix.c)
const PT_MAGIC: u32 = 0x032957;
/// #define PT_VALID 1 (block/partitions/ultrix.c)
const PT_VALID: u32 = 1;

/// One partition as the scanner found it. The number is the slot index (1..8)
/// because put_partition() stores entries at exactly that index.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// Slot index (1..8).
    pub number: i32,
    /// First sector of the partition (pi_blkoff).
    pub from: u64,
    /// Length in sectors (pi_nblocks).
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

    /// Appends one entry, flagging overflow if the caller's buffer is full.
    fn push(&mut self, e: Entry) {
        if self.len < self.buf.len() {
            self.buf[self.len] = e;
            self.len += 1;
        } else {
            self.full = true;
        }
    }
}

fn le32(s: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([s[off], s[off + 1], s[off + 2], s[off + 3]])
}

/// Parses the Ultrix label in sector LABEL_SECTOR.
///
/// Returns 1 when the sector holds an Ultrix disklabel we own, 0 when it does
/// not, and -1 when the sector could not be read, mirroring the return values
/// of ultrix_partition().
pub fn parse<R: SectorReader>(rd: &mut R, w: &mut Writer<'_>) -> i32 {
    let mut data = [0u8; SECTOR_LEN];
    match rd.read(LABEL_SECTOR) {
        Some(d) => data.copy_from_slice(d),
        None => return -1,
    }
    let label: &[u8] = &data[LABEL_OFF..LABEL_OFF + LABEL_SIZE];

    if le32(label, MAGIC_OFF) != PT_MAGIC || le32(label, VALID_OFF) != PT_VALID {
        return 0;
    }

    for i in 0..MAX_PARTITIONS {
        let e = &label[PART_BASE + i * PART_LEN..PART_BASE + (i + 1) * PART_LEN];
        let nblocks = le32(e, NBLOCKS_OFF) as i32;
        if nblocks == 0 {
            continue;
        }
        // ultrix.c tests the signed s32 pi_nblocks and then hands it to
        // put_partition(), whose sector_t parameter widens a negative value
        // to a huge unsigned size; blk_add_partition() bounds it later.
        // Widen the same way instead of rejecting the entry.
        let size = nblocks as u64;
        let from = le32(e, BLKOFF_OFF) as u64;
        w.push(Entry {
            number: (i + 1) as i32,
            from,
            size,
        });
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
#[no_mangle]
pub unsafe extern "C" fn rust_ultrix_parse(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    out: *mut Entry,
    cap: i32,
    out_len: *mut usize,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
    if out.is_null() || out_len.is_null() || cap <= 0 {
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
