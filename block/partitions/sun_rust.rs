// SPDX-License-Identifier: GPL-2.0
//! Sun (SPARC) disklabel partition table parser.
//!
//! The rules mirror block/partitions/sun.c one for one; comments here only
//! record why a rule exists or where behaviour is subtle. Field offsets come
//! from the struct sun_disklabel layout used by sun.c (the public sun.h was
//! removed by commit cbb5cb3b29f9e, the layout lives in sun.c); the constants
//! below sit next to the offsets they describe instead of being copied around.

use core::ffi::c_void;

/// Bytes of one logical sector used by the Sun label format. sun.c always
/// reads sector 0 as a raw 512-byte unit; the partition start and size fields
/// are already expressed in 512-byte sectors, so unlike the MBR parser there
/// is no block-size scale factor.
pub const SECTOR_LEN: usize = 512;

// Sector 0 layout of struct sun_disklabel (sun.c). The numbers are the
// byte offsets inside the sector; the parser indexes them directly and
// never dereferences a struct pointer, so unaligned images are safe.
const VTOC_VERSION_OFF: usize = 128;
const VTOC_NPARTS_OFF: usize = 140;
const VTOC_INFO_OFF: usize = 142; // infos[8], one id:u16 + flags:u16 each
const VTOC_SANITY_OFF: usize = 188;
const NTRKS_OFF: usize = 436;
const NSECT_OFF: usize = 438;
const PART_OFF: usize = 444; // partitions[8], start_cylinder:u32 + num_sectors:u32
const MAGIC_OFF: usize = 508;

const SUN_LABEL_MAGIC: u16 = 0xDABE;
const SUN_VTOC_SANITY: u32 = 0x600DDEEE;
/// sun.c only accepts VTOC version 1; anything else falls back to the plain
/// 8-entry table with no per-partition flags.
const VTOC_VERSION_ONE: u32 = 1;
/// Maximum number of entries the on-disk tables can ever produce.
const MAX_PARTS: usize = 8;

/// Partition id of the whole-disk entry (sun.c enum SUN_WHOLE_DISK).
const SUN_WHOLE_DISK: u16 = 5;
/// Partition id used by sun.c and sgi.c to mark Linux RAID autodetection.
const LINUX_RAID_PARTITION: u16 = 0xfd;

/// ADDPART_FLAG_RAID from block/blk.h
pub const ADDPART_FLAG_RAID: i32 = 1;
/// ADDPART_FLAG_WHOLEDISK from block/blk.h
pub const ADDPART_FLAG_WHOLEDISK: i32 = 2;

/// One partition as the caller wants it. The number is the 1-based slot
/// index (1..8), mirroring the `slot` counter in sun.c; the caller stores
/// entries at exactly that index.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// 1-based slot index (1..8), as sun.c numbers its partitions.
    pub number: i32,
    /// First sector of the partition, in 512-byte sectors.
    pub from: u64,
    /// Length in 512-byte sectors.
    pub size: u64,
    /// ADDPART_FLAG_* bits.
    pub flags: i32,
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

fn be16(s: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([s[off], s[off + 1]])
}

fn be32(s: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([s[off], s[off + 1], s[off + 2], s[off + 3]])
}

/// sun.c checks the whole sector: every 16-bit big-endian word from the last
/// one (the csum field itself) down to word 0 is xor-folded, and a correct
/// label stores the value that makes the result zero.
fn checksum_ok(s: &[u8]) -> bool {
    let mut csum: u16 = 0;
    for i in 0..(SECTOR_LEN / 2) {
        csum ^= be16(s, i * 2);
    }
    csum == 0
}

/// Parses a Sun disklabel from sector 0.
///
/// Returns 1 when the sector is a Sun label we own, 0 when it is not (caller
/// tries the next parser), -1 when sector 0 could not be read, mirroring
/// sun_partition()'s return values. Two extra codes are used for cases the C
/// parser handles as side effects inside the function:
///
/// * 2: the label magic matched but the checksum is bad. sun.c prints
///   "Sun disklabel: Csum bad" and returns 0; the shim reproduces the print
///   and the 0.
/// * -3 (returned by the FFI wrapper, not here): the caller's entry buffer
///   was exhausted, which must never be silently ignored.
pub fn parse<R: SectorReader>(rd: &mut R, w: &mut Writer<'_>) -> i32 {
    // Copy sector 0 so the borrow of the reader ends before the writer is
    // touched; the label is small and read once.
    let mut sec0 = [0u8; SECTOR_LEN];
    match rd.read(0) {
        Some(d) => sec0.copy_from_slice(d),
        None => return -1,
    }
    let data: &[u8] = &sec0;

    if be16(data, MAGIC_OFF) != SUN_LABEL_MAGIC {
        return 0;
    }

    if !checksum_ok(data) {
        return 2;
    }

    // Use the VTOC table when it is a validated layout: exact sanity value,
    // version 1 and at most 8 entries. Anything else uses all 8 entries with
    // no per-partition flags, exactly like sun.c.
    let sanity = be32(data, VTOC_SANITY_OFF);
    let version = be32(data, VTOC_VERSION_OFF);
    let vtoc_nparts = be16(data, VTOC_NPARTS_OFF);
    let mut use_vtoc = sanity == SUN_VTOC_SANITY && version == VTOC_VERSION_ONE && vtoc_nparts <= 8;
    let nparts = if use_vtoc {
        vtoc_nparts as usize
    } else {
        MAX_PARTS
    };

    // Old Linux-Sun partitions predate the VTOC validation and carry all-zero
    // sanity/version/nparts; sun.c keeps reading those through the VTOC path.
    use_vtoc = use_vtoc || (sanity == 0 && version == 0 && vtoc_nparts == 0);

    // Sectors per cylinder. Both factors are u16, so the product never
    // exceeds 2^32 and is stored exactly in u64. sun.c computes it in int,
    // which overflows on crafted labels; the Rust side agrees with C for
    // every sane value (see the commit message).
    let spc: u64 = be16(data, NTRKS_OFF) as u64 * be16(data, NSECT_OFF) as u64;

    for i in 0..nparts {
        let poff = PART_OFF + i * 8;
        let num_sectors = be32(data, poff + 4) as u64;
        if num_sectors == 0 {
            continue;
        }
        // st_sector follows sun.c's unsigned long arithmetic: it wraps at
        // the pointer width (u64 on 64-bit kernels, u32 on 32-bit kernels).
        let st_sector = ((be32(data, poff) as usize) * (spc as usize)) as u64;
        let mut flags = 0i32;
        if use_vtoc {
            let id = be16(data, VTOC_INFO_OFF + i * 4);
            if id == LINUX_RAID_PARTITION {
                flags |= ADDPART_FLAG_RAID;
            } else if id == SUN_WHOLE_DISK {
                flags |= ADDPART_FLAG_WHOLEDISK;
            }
        }
        w.push(Entry {
            number: (i + 1) as i32,
            from: st_sector,
            size: num_sectors,
            flags,
        });
    }

    1
}

// --- FFI glue -------------------------------------------------------------
//
// The kernel keeps its own state type (parsed_partitions) and sector cache,
// so both are reached through callbacks. Keeping this boundary small is what
// lets the parser above be tested byte-for-byte from userspace.

/// Reads one 512-byte sector into `out`; returns false on I/O error.
pub type ReadSectorFn = unsafe extern "C" fn(ctx: *mut c_void, sector: u64, out: *mut u8) -> bool;

struct CReader {
    ctx: *mut c_void,
    read: ReadSectorFn,
    buf: [u8; SECTOR_LEN],
}

impl SectorReader for CReader {
    fn read(&mut self, sector: u64) -> Option<&[u8]> {
        // SAFETY: ctx and read stay valid for the duration of the call and
        // buf is SECTOR_LEN writable bytes, per the rust_sun_parse contract.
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
pub unsafe extern "C" fn rust_sun_parse(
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
    // SAFETY: out_len is a valid pointer, per the function contract.
    unsafe { *out_len = w.len() };
    if w.is_full() {
        return -3;
    }
    ret
}
