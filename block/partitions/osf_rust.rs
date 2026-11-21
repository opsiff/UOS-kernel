// SPDX-License-Identifier: GPL-2.0
//! OSF/1 (Tru64 UNIX) disk label parser.
//
// The rules mirror block/partitions/osf.c one for one; comments here only
// record why a rule exists or where behaviour is subtle. Field offsets come
// from struct disklabel in block/partitions/osf.c; the constants below sit
// next to the offsets they describe instead of being copied around.

use core::ffi::c_void;

/// Bytes of one logical sector. The label sits in sector 0, like the C side.
pub const SECTOR_LEN: usize = 512;

/// struct disklabel sits at offset 64 of sector 0 (osf.c casts data+64).
const LABEL_OFF: usize = 64;

// struct disklabel field offsets inside the label (osf.c layout).
const MAGIC2_OFF: usize = 132; // d_magic2
const NPART_OFF: usize = 138; // d_npartitions
const PARTS_OFF: usize = 148; // d_partitions[]
const PART_LEN: usize = 16; // sizeof(struct d_partition)

// struct d_partition field offsets (packed in the label).
const P_SIZE_OFF: usize = 0; // p_size
const P_OFFSET_OFF: usize = 4; // p_offset

/// DISKLABELMAGIC from osf.c; both d_magic and d_magic2 must match it.
const DISKLABEL_MAGIC: u32 = 0x8256_4557;

/// MAX_OSF_PARTITIONS from osf.c; labels claiming more are rejected.
const MAX_OSF_PARTITIONS: usize = 18;

/// One partition as the caller wants it. The number is the slot index (1..)
/// and is needed because the caller stores entries at exactly that index.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// Slot index (1..), mirroring the slot counter in osf.c.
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

    /// True when an entry had to be dropped; the caller must treat the parse as
    /// failed rather than silently losing partitions.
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

fn le32(s: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([s[off], s[off + 1], s[off + 2], s[off + 3]])
}

fn le16(s: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([s[off], s[off + 1]])
}

/// Parses an OSF/1 disklabel from sector 0.
///
/// Returns 1 when the sector carries a label we own, 0 when it does not
/// (caller tries the next parser), -1 when sector 0 could not be read,
/// mirroring osf_partition()'s return values.
pub fn parse<R: SectorReader>(rd: &mut R, limit: i32, w: &mut Writer<'_>) -> i32 {
    // Copy sector 0 so the borrow of the reader ends before the entries are
    // written; the caller may want the reader again afterwards.
    let mut sec0 = [0u8; SECTOR_LEN];
    match rd.read(0) {
        Some(d) => sec0.copy_from_slice(d),
        None => return -1,
    }
    let label: &[u8] = &sec0[LABEL_OFF..];

    if le32(label, 0) != DISKLABEL_MAGIC {
        return 0;
    }
    if le32(label, MAGIC2_OFF) != DISKLABEL_MAGIC {
        return 0;
    }
    let npartitions = le16(label, NPART_OFF) as usize;
    if npartitions > MAX_OSF_PARTITIONS {
        return 0;
    }

    // The slot counter advances over every entry, including zero-size ones,
    // exactly like osf.c: a zero-size first entry still pushes the next
    // partition into slot 2.
    let mut slot = 1i32;
    for i in 0..npartitions {
        if slot == limit {
            break;
        }
        let p = &label[PARTS_OFF + i * PART_LEN..PARTS_OFF + (i + 1) * PART_LEN];
        let size = le32(p, P_SIZE_OFF);
        if size != 0 {
            let from = le32(p, P_OFFSET_OFF);
            w.push(Entry {
                number: slot,
                from: from as u64,
                size: size as u64,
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
pub unsafe extern "C" fn rust_osf_parse(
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
