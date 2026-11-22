// SPDX-License-Identifier: GPL-2.0
//! IBM DASD disk label (VOL1/LNX1/CMS1) partition parser.
//!
//! Mirrors block/partitions/ibm.c one for one; comments here only record why
//! a rule exists or where behaviour is subtle. Field offsets come from the
//! struct definitions in arch/s390/include/uapi/asm/vtoc.h and the EBCDIC
//! tables from arch/s390/kernel/ebcdic.c (script-extracted, see
//! tools/testing/selftests/block/partitions/extract-ebcdic.py); the constants
//! below sit next to the offsets they describe instead of being copied
//! around. The parser indexes sector buffers directly and never dereferences
//! a struct pointer, so it needs no s390 headers and can be tested from
//! userspace. IBM_PARTITION is S390-only, so in the kernel this file is only
//! built on s390.

use core::ffi::c_void;

/// Bytes of one logical sector. All on-disk structures are read through
/// read_part_sector(), which returns whole sectors; the parser copies the
/// label and format1-label bytes out of it exactly like ibm.c memcpy().
pub const SECTOR_LEN: usize = 512;

/// Size of union label_t (ibm.c), the largest of vtoc_volume_label_cdl (84),
/// vtoc_volume_label_ldl (88) and vtoc_cms_label (80). find_label() copies
/// this many bytes out of the sector.
pub const LABEL_UNION_SIZE: usize = 88;

/// Size of struct vtoc_format1_label (uapi/asm/vtoc.h); find_vol1_partitions()
/// reads this many bytes per format1 label.
pub const F1_SIZE: usize = 140;

/// DASD_VOL_ID_LEN from ibm.c: bytes of a volume identifier.
pub const DASD_VOL_ID_LEN: usize = 6;

/// DASD_VOL_TYPE_LEN from ibm.c: bytes of a volume label type.
pub const DASD_VOL_TYPE_LEN: usize = 4;

// struct vtoc_volume_label_cdl (uapi/asm/vtoc.h): volid at 8, the VTOC
// address (struct vtoc_cchhb) at 15.
const VOL_VOLID: usize = 8;
const VOL_VTOC: usize = 15;

// struct vtoc_volume_label_ldl: volid at 4, ldl_version at 79 and
// formatted_blocks at 80.
const LNX_VOLID: usize = 4;
const LNX_LDL_VERSION: usize = 79;
const LNX_FORMATTED_BLOCKS: usize = 80;

// struct vtoc_cms_label: block_size at 12, block_count at 28 and disk_offset
// at 52.
const CMS_BLOCK_SIZE: usize = 12;
const CMS_BLOCK_COUNT: usize = 28;
const CMS_DISK_OFFSET: usize = 52;

// struct vtoc_cchh: cc at 0, hh at 2. struct vtoc_cchhb adds b at 4.
const CCHH_CC: usize = 0;
const CCHH_HH: usize = 2;
const CCHHB_B: usize = 4;

// struct vtoc_format1_label: DS1FMTID at 44; the first extent DS1EXT1 starts
// at 105 with llimit at 107 and ulimit at 111.
const F1_DS1FMTID: usize = 44;
const F1_LLIMIT: usize = 107;
const F1_ULIMIT: usize = 111;

// _ascebc['0'..'9'] values (EBCDIC 037); DS1FMTID is compared against these
// bytes before any conversion.
const EBC_1: u8 = 0xF1;
const EBC_4: u8 = 0xF4;
const EBC_5: u8 = 0xF5;
const EBC_7: u8 = 0xF7;
const EBC_8: u8 = 0xF8;
const EBC_9: u8 = 0xF9;

// dasd_information2_t values (uapi/asm/dasd.h).
/// DASD_FORMAT_LDL from uapi/asm/dasd.h.
pub const DASD_FORMAT_LDL: u32 = 1;

/// DASD_VOLLBL_TYPE_* from ibm.c.
pub const DASD_VOLLBL_TYPE_VOL1: i32 = 0;
/// DASD_VOLLBL_TYPE_LNX1 from ibm.c.
pub const DASD_VOLLBL_TYPE_LNX1: i32 = 1;
/// DASD_VOLLBL_TYPE_CMS1 from ibm.c.
pub const DASD_VOLLBL_TYPE_CMS1: i32 = 2;

// Event kinds, mirrors the kind constants in ibm_rust.h; keep the numbers
// identical.
/// "VOL1/%8s:" header, volume name in the entry.
pub const EVT_HEADER_VOL1: u8 = 0;
/// "LNX1/%8s:" header.
pub const EVT_HEADER_LNX1: u8 = 1;
/// "CMS1/%8s:" header.
pub const EVT_HEADER_CMS1: u8 = 2;
/// "CMS1/%8s(MDSK):" header.
pub const EVT_HEADER_CMS1_MDSK: u8 = 3;
/// "(nonl)" marker of the backward-compatibility path.
pub const EVT_NONL: u8 = 4;
/// A partition handed to put_partition().
pub const EVT_PART: u8 = 5;
/// Trailing newline.
pub const EVT_NL: u8 = 6;

// _ebcasc[] from arch/s390/kernel/ebcdic.c (EBCDIC 037 to ASCII, IBM PC
// 437). Script-extracted by
// tools/testing/selftests/block/partitions/extract-ebcdic.py, which refuses
// to run when the table below drifts from the kernel file.
const EBCASC_TBL: [u8; 256] = [
    0x00, 0x01, 0x02, 0x03, 0x07, 0x09, 0x07, 0x7F, 0x07, 0x07, 0x07, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x07, 0x0A, 0x08, 0x07, 0x18, 0x19, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x07, 0x07, 0x1C, 0x07, 0x07, 0x0A, 0x17, 0x1B, 0x07, 0x07, 0x07, 0x07, 0x07, 0x05, 0x06, 0x07,
    0x07, 0x07, 0x16, 0x07, 0x07, 0x07, 0x07, 0x04, 0x07, 0x07, 0x07, 0x07, 0x14, 0x15, 0x07, 0x1A,
    0x20, 0xFF, 0x83, 0x84, 0x85, 0xA0, 0x07, 0x86, 0x87, 0xA4, 0x9B, 0x2E, 0x3C, 0x28, 0x2B, 0x7C,
    0x26, 0x82, 0x88, 0x89, 0x8A, 0xA1, 0x8C, 0x07, 0x8D, 0xE1, 0x21, 0x24, 0x2A, 0x29, 0x3B, 0xAA,
    0x2D, 0x2F, 0x07, 0x8E, 0x07, 0x07, 0x07, 0x8F, 0x80, 0xA5, 0x07, 0x2C, 0x25, 0x5F, 0x3E, 0x3F,
    0x07, 0x90, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x70, 0x60, 0x3A, 0x23, 0x40, 0x27, 0x3D, 0x22,
    0x07, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0xAE, 0xAF, 0x07, 0x07, 0x07, 0xF1,
    0xF8, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72, 0xA6, 0xA7, 0x91, 0x07, 0x92, 0x07,
    0xE6, 0x7E, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0xAD, 0xAB, 0x07, 0x07, 0x07, 0x07,
    0x5E, 0x9C, 0x9D, 0xFA, 0x07, 0x07, 0x07, 0xAC, 0xAB, 0x07, 0x5B, 0x5D, 0x07, 0x07, 0x07, 0x07,
    0x7B, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x07, 0x93, 0x94, 0x95, 0xA2, 0x07,
    0x7D, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50, 0x51, 0x52, 0x07, 0x96, 0x81, 0x97, 0xA3, 0x98,
    0x5C, 0xF6, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0xFD, 0x07, 0x99, 0x07, 0x07, 0x07,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x07, 0x07, 0x9A, 0x07, 0x07, 0x07,
];

/// The fields of dasd_information2_t the parser reads. The shim fills this
/// from the real struct (whose cu_type/dev_type are bitfields); the parser
/// never sees the bitfield layout.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DasdInfo {
    /// info->cu_type.
    pub cu_type: u32,
    /// info->dev_type.
    pub dev_type: u32,
    /// info->label_block.
    pub label_block: u32,
    /// info->format.
    pub format: u32,
    /// info->type (4 bytes) plus the byte that follows it in memory; the
    /// strcmp(info->type, "ECKD") of ibm.c reads that fifth byte.
    pub kind: [u8; 5],
}

/// One replayable output of the parser. The caller reproduces the pp_buf
/// text and put_partition() calls of ibm.c in this order.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// Partition number for part events.
    pub number: i32,
    /// Part events: start sector in 512-byte units.
    pub from: u64,
    /// Part events: length in 512-byte units.
    pub size: u64,
    /// One of EVT_*.
    pub kind: u8,
    /// Volume name for header events. The parser copies the six on-disk
    /// bytes and terminates the array, so the caller's "%8s" cannot
    /// over-read.
    pub name: [u8; DASD_VOL_ID_LEN + 1],
}

/// Sector source. Implementations may cache; the parser requires the returned
/// slice to be exactly SECTOR_LEN bytes.
pub trait SectorReader {
    /// Returns the 512-byte sector at 'sector', or None on I/O error or
    /// beyond-end-of-device, mirroring read_part_sector().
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

fn be64(s: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        s[off],
        s[off + 1],
        s[off + 2],
        s[off + 3],
        s[off + 4],
        s[off + 5],
        s[off + 6],
        s[off + 7],
    ])
}

/// cchh2blk() from ibm.c: block number from a cyl-cyl-head-head address.
/// The on-disk cc/hh fields are big-endian (s390 native), so they are read
/// with from_be_bytes.
fn cchh2blk(p: &[u8], heads: u64, sectors: u64) -> u64 {
    let hh = be16(p, CCHH_HH) as u64;
    let cc = be16(p, CCHH_CC) as u64;
    let cyl = (hh & 0xFFF0) << 12 | cc;
    let head = hh & 0x000F;
    cyl * heads * sectors + head * sectors
}

/// cchhb2blk() from ibm.c, the block-number variant with an explicit block.
fn cchhb2blk(p: &[u8], heads: u64, sectors: u64) -> u64 {
    cchh2blk(p, heads, sectors) + p[CCHHB_B] as u64
}

/// get_label_by_type() from ibm.c. The type bytes arrive EBCDIC-converted,
/// exactly like the C helper sees them.
fn get_label_by_type(ty: &[u8]) -> i32 {
    if ty == b"VOL1" {
        DASD_VOLLBL_TYPE_VOL1
    } else if ty == b"LNX1" {
        DASD_VOLLBL_TYPE_LNX1
    } else if ty == b"CMS1" {
        DASD_VOLLBL_TYPE_CMS1
    } else {
        -1
    }
}

/// Converts 'nr' EBCDIC bytes in place, the EBCASC() of ibm.c.
fn ebcdic_to_ascii(buf: &mut [u8], nr: usize) {
    for b in &mut buf[..nr] {
        *b = EBCASC_TBL[*b as usize];
    }
}

fn push_header(w: &mut Writer<'_>, kind: u8, name: &[u8; DASD_VOL_ID_LEN + 1]) {
    w.push(Entry {
        number: 0,
        from: 0,
        size: 0,
        kind,
        name: *name,
    });
}

fn push_part(w: &mut Writer<'_>, number: i32, from: u64, size: u64) {
    w.push(Entry {
        number,
        from,
        size,
        kind: EVT_PART,
        name: [0; DASD_VOL_ID_LEN + 1],
    });
}

fn push_nl(w: &mut Writer<'_>) {
    w.push(Entry {
        number: 0,
        from: 0,
        size: 0,
        kind: EVT_NL,
        name: [0; DASD_VOL_ID_LEN + 1],
    });
}

fn read_into<R: SectorReader>(rd: &mut R, sector: u64, out: &mut [u8; SECTOR_LEN]) -> bool {
    match rd.read(sector) {
        Some(d) => {
            out.copy_from_slice(d);
            true
        }
        None => false,
    }
}

/// find_label() from ibm.c: looks for a valid label on up to three test
/// sectors and returns true with the label copied into 'label', the volume
/// name EBCDIC-converted into 'name', the type into 'ty' and the sector it
/// was found on in 'labelsect'.
fn find_label<R: SectorReader>(
    rd: &mut R,
    info: Option<&DasdInfo>,
    blocksize: i32,
    label: &mut [u8; LABEL_UNION_SIZE],
    labelsect: &mut u64,
    name: &mut [u8; DASD_VOL_ID_LEN + 1],
    ty: &mut [u8; DASD_VOL_TYPE_LEN + 1],
) -> bool {
    let mut testsect: [u64; 3] = [0; 3];
    let testcount: usize;

    if let Some(info) = info {
        if (info.cu_type == 0x6310 && info.dev_type == 0x9336)
            || (info.cu_type == 0x3880 && info.dev_type == 0x3370)
        {
            testsect[0] = info.label_block as u64;
        } else {
            // unsigned int arithmetic in C, so the product wraps.
            testsect[0] = info.label_block.wrapping_mul((blocksize >> 9) as u32) as u64;
        }
        testcount = 1;
    } else {
        testsect[0] = 1;
        testsect[1] = (blocksize >> 9) as u64;
        testsect[2] = (2 * (blocksize >> 9)) as u64;
        testcount = 3;
    }
    for i in 0..testcount {
        let mut sec = [0u8; SECTOR_LEN];
        if !read_into(rd, testsect[i], &mut sec) {
            continue;
        }
        label.copy_from_slice(&sec[..LABEL_UNION_SIZE]);
        ty[..DASD_VOL_TYPE_LEN].copy_from_slice(&sec[..DASD_VOL_TYPE_LEN]);
        ebcdic_to_ascii(ty, DASD_VOL_TYPE_LEN);
        match get_label_by_type(&ty[..DASD_VOL_TYPE_LEN]) {
            DASD_VOLLBL_TYPE_VOL1 => {
                name[..DASD_VOL_ID_LEN]
                    .copy_from_slice(&label[VOL_VOLID..VOL_VOLID + DASD_VOL_ID_LEN]);
                ebcdic_to_ascii(name, DASD_VOL_ID_LEN);
                *labelsect = testsect[i];
                return true;
            }
            DASD_VOLLBL_TYPE_LNX1 | DASD_VOLLBL_TYPE_CMS1 => {
                name[..DASD_VOL_ID_LEN]
                    .copy_from_slice(&label[LNX_VOLID..LNX_VOLID + DASD_VOL_ID_LEN]);
                ebcdic_to_ascii(name, DASD_VOL_ID_LEN);
                *labelsect = testsect[i];
                return true;
            }
            _ => {}
        }
    }
    false
}

/// find_vol1_partitions() from ibm.c: walks the format1/format8 label chain
/// starting at the VTOC address of a CDL label. Returns 1 when the walk ended
/// on a label the parser owns, -1 when a sector read failed, mirroring the C
/// function.
fn find_vol1_partitions<R: SectorReader>(
    rd: &mut R,
    heads: u8,
    sectors: u8,
    blocksize: i32,
    name: &[u8; DASD_VOL_ID_LEN + 1],
    label: &[u8; LABEL_UNION_SIZE],
    limit: i32,
    w: &mut Writer<'_>,
) -> i32 {
    push_header(w, EVT_HEADER_VOL1, name);
    let secperblk: i32 = blocksize >> 9;
    let mut blk =
        cchhb2blk(&label[VOL_VTOC..VOL_VTOC + 5], heads as u64, sectors as u64).wrapping_add(1);
    let mut counter: i32 = 0;
    let mut sec = [0u8; SECTOR_LEN];
    let mut have_data = read_into(rd, blk.wrapping_mul(secperblk as u64), &mut sec);
    while have_data {
        let f1 = [&sec[..F1_SIZE]];
        let f1 = f1[0];
        let fmtid = f1[F1_DS1FMTID];
        // skip FMT4 / FMT5 / FMT7 labels (and FMT9, as in C)
        if fmtid == EBC_4 || fmtid == EBC_5 || fmtid == EBC_7 || fmtid == EBC_9 {
            blk = blk.wrapping_add(1);
            have_data = read_into(rd, blk.wrapping_mul(secperblk as u64), &mut sec);
            continue;
        }
        // only FMT1 and 8 labels valid at this point
        if fmtid != EBC_1 && fmtid != EBC_8 {
            break;
        }
        // loff_t arithmetic in C: the sector_t sums convert to signed, and
        // the products wrap like two's complement.
        let mut offset =
            cchh2blk(&f1[F1_LLIMIT..F1_LLIMIT + 4], heads as u64, sectors as u64) as i64;
        let mut size = cchh2blk(&f1[F1_ULIMIT..F1_ULIMIT + 4], heads as u64, sectors as u64)
            .wrapping_sub(offset as u64)
            .wrapping_add(sectors as u64) as i64;
        offset = offset.wrapping_mul(secperblk as i64);
        size = size.wrapping_mul(secperblk as i64);
        if counter >= limit {
            break;
        }
        push_part(w, counter + 1, offset as u64, size as u64);
        counter += 1;
        blk = blk.wrapping_add(1);
        have_data = read_into(rd, blk.wrapping_mul(secperblk as u64), &mut sec);
    }
    push_nl(w);
    if !have_data {
        return -1;
    }
    1
}

/// find_lnx1_partitions() from ibm.c: the single LNX1 partition. Returns 1
/// always, like the C function.
fn find_lnx1_partitions(
    heads: u8,
    sectors: u8,
    cylinders: u16,
    blocksize: i32,
    nr_sectors: u64,
    name: &[u8; DASD_VOL_ID_LEN + 1],
    label: &[u8; LABEL_UNION_SIZE],
    labelsect: u64,
    info: Option<&DasdInfo>,
    w: &mut Writer<'_>,
) -> i32 {
    push_header(w, EVT_HEADER_LNX1, name);
    let secperblk: i32 = blocksize >> 9;
    let mut size: i64;
    if label[LNX_LDL_VERSION] == 0xf2 {
        size = be64(label, LNX_FORMATTED_BLOCKS).wrapping_mul(secperblk as u64) as i64;
    } else {
        // geo->cylinders * geo->heads * geo->sectors * secperblk in int
        // arithmetic, which wraps at 32 bits.
        let geo_size = (cylinders as i32)
            .wrapping_mul(heads as i32)
            .wrapping_mul(sectors as i32)
            .wrapping_mul(secperblk) as i64;
        size = nr_sectors as i64;
        if size != geo_size {
            match info {
                None => {
                    push_nl(w);
                    return 1;
                }
                Some(info) => {
                    if info.kind == *b"ECKD\0" {
                        if geo_size < size {
                            size = geo_size;
                        }
                    }
                }
            }
        }
    }
    let offset = labelsect.wrapping_add(secperblk as u64) as i64;
    push_part(w, 1, offset as u64, size.wrapping_sub(offset) as u64);
    push_nl(w);
    1
}

/// find_cms1_partitions() from ibm.c: the single CMS1 partition. Returns 1
/// always, like the C function.
// The C signature carries blocksize and overwrites it from the CMS label
// without ever reading the caller's value; keep the parameter for signature
// parity but mark it unused.
fn find_cms1_partitions(
    _blocksize: i32,
    name: &[u8; DASD_VOL_ID_LEN + 1],
    label: &[u8; LABEL_UNION_SIZE],
    labelsect: u64,
    w: &mut Writer<'_>,
) -> i32 {
    let blocksize = be32(label, CMS_BLOCK_SIZE) as i32;
    let secperblk: i32 = blocksize >> 9;
    let offset: i64;
    let size: i64;
    if be32(label, CMS_DISK_OFFSET) != 0 {
        push_header(w, EVT_HEADER_CMS1_MDSK, name);
        // disk is reserved minidisk; unsigned int arithmetic in C
        offset = be32(label, CMS_DISK_OFFSET).wrapping_mul(secperblk as u32) as u64 as i64;
        size = be32(label, CMS_BLOCK_COUNT)
            .wrapping_sub(1)
            .wrapping_mul(secperblk as u32) as u64 as i64;
    } else {
        push_header(w, EVT_HEADER_CMS1, name);
        if labelsect == 1 {
            // Special case for FBA devices: the CMS label of a DIAG disk
            // sits in sector 1 but the partition still starts in block 2.
            offset = (2i32).wrapping_mul(secperblk) as i64;
        } else {
            offset = labelsect.wrapping_add(secperblk as u64) as i64;
        }
        size = be32(label, CMS_BLOCK_COUNT).wrapping_mul(secperblk as u32) as u64 as i64;
    }
    push_part(w, 1, offset as u64, size.wrapping_sub(offset) as u64);
    push_nl(w);
    1
}

/// Parses an IBM DASD disk label, mirroring ibm_partition()'s return values:
/// 1 when the disk was claimed, 0 otherwise (read errors inside find_label
/// fall through to 0), and -1 when a format1 label chain read failed after
/// the disk was claimed.
///
/// 'label' must be at least LABEL_UNION_SIZE bytes; None reproduces the
/// kmalloc failure of ibm.c, which returns 0 without any output. 'info'
/// carries the dasd_information2_t fields when the DASD driver filled them.
pub fn parse<R: SectorReader>(
    rd: &mut R,
    heads: u8,
    sectors: u8,
    cylinders: u16,
    blocksize: i32,
    nr_sectors: u64,
    limit: i32,
    info: Option<&DasdInfo>,
    label: Option<&mut [u8; LABEL_UNION_SIZE]>,
    w: &mut Writer<'_>,
) -> i32 {
    let mut res: i32 = 0;

    let label = match label {
        Some(l) => l,
        None => return 0,
    };

    let mut name: [u8; DASD_VOL_ID_LEN + 1] = [0; DASD_VOL_ID_LEN + 1];
    let mut ty: [u8; DASD_VOL_TYPE_LEN + 1] = [0; DASD_VOL_TYPE_LEN + 1];
    let mut labelsect: u64 = 0;

    let found = find_label(
        rd,
        info,
        blocksize,
        label,
        &mut labelsect,
        &mut name,
        &mut ty,
    );
    if found {
        match get_label_by_type(&ty[..DASD_VOL_TYPE_LEN]) {
            DASD_VOLLBL_TYPE_VOL1 => {
                res = find_vol1_partitions(rd, heads, sectors, blocksize, &name, label, limit, w);
            }
            DASD_VOLLBL_TYPE_LNX1 => {
                res = find_lnx1_partitions(
                    heads, sectors, cylinders, blocksize, nr_sectors, &name, label, labelsect,
                    info, w,
                );
            }
            DASD_VOLLBL_TYPE_CMS1 => {
                res = find_cms1_partitions(blocksize, &name, label, labelsect, w);
            }
            _ => {}
        }
    } else if let Some(info) = info {
        // backward compatibility: a DASD device is claimed even without a
        // valid label; in LDL format it gets one partition as if it had an
        // LNX1 label.
        res = 1;
        if info.format == DASD_FORMAT_LDL {
            w.push(Entry {
                number: 0,
                from: 0,
                size: 0,
                kind: EVT_NONL,
                name: [0; DASD_VOL_ID_LEN + 1],
            });
            let size = nr_sectors as i64;
            // (label_block + 1) * (blocksize >> 9) in unsigned int
            let offset = info
                .label_block
                .wrapping_add(1)
                .wrapping_mul((blocksize >> 9) as u32) as u64 as i64;
            push_part(w, 1, offset as u64, size.wrapping_sub(offset) as u64);
            push_nl(w);
        }
    }
    res
}

// --- FFI glue -------------------------------------------------------------
//
// The kernel keeps its own state type (parsed_partitions) and sector cache,
// so both are reached through callbacks. Keeping this boundary small is what
// lets the parser above be tested byte-for-byte from userspace.

/// Reads one 512-byte sector into 'out'; returns false on I/O error.
pub type ReadSectorFn = unsafe extern "C" fn(ctx: *mut c_void, sector: u64, out: *mut u8) -> bool;

struct CReader {
    ctx: *mut c_void,
    read: ReadSectorFn,
    buf: [u8; SECTOR_LEN],
}

impl SectorReader for CReader {
    fn read(&mut self, sector: u64) -> Option<&[u8]> {
        // SAFETY: ctx and read stay valid for the duration of the call and
        // buf is SECTOR_LEN writable bytes, per the rust_ibm_parse contract.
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
///
/// ctx/read must stay valid for the duration of the call, out must point to
/// cap writable Entry slots, out_len must be a valid pointer, and label,
/// when non-NULL, must point to LABEL_UNION_SIZE writable bytes. info, when
/// non-NULL, must point to a valid DasdInfo.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_ibm_parse(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    heads: u8,
    sectors: u8,
    cylinders: u16,
    blocksize: i32,
    nr_sectors: u64,
    limit: i32,
    info: *const DasdInfo,
    label: *mut u8,
    out: *mut Entry,
    cap: i32,
    out_len: *mut usize,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
    // limit <= 0 is unreachable in-kernel (core.c sets state->limit to
    // DISK_MAX_PARTS); the guard is defensive only, like the other parsers.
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
    // SAFETY: the caller guarantees info points to a valid DasdInfo, per the
    // function contract.
    let info = unsafe { info.as_ref() };
    // SAFETY: the caller guarantees label points to LABEL_UNION_SIZE
    // writable bytes, per the function contract.
    let label = if label.is_null() {
        None
    } else {
        Some(unsafe {
            &mut *core::ptr::slice_from_raw_parts_mut(label, LABEL_UNION_SIZE)
                .cast::<[u8; LABEL_UNION_SIZE]>()
        })
    };
    let ret = parse(
        &mut rd, heads, sectors, cylinders, blocksize, nr_sectors, limit, info, label, &mut w,
    );
    // SAFETY: out_len is a valid pointer, per the function contract.
    unsafe { *out_len = w.len() };
    if w.is_full() {
        // Unreachable with the documented cap (one header event, at most
        // limit part events and one newline fit in limit + IBM_EVENT_SLACK
        // slots); report it rather than silently dropping partitions.
        return -3;
    }
    ret
}
