// SPDX-License-Identifier: GPL-2.0
//! Amiga Rigid Disk Block partition table parser.
//!
//! Mirrors block/partitions/amiga.c one for one; comments here only record
//! why a rule exists or where behaviour is subtle. Field offsets come from
//! struct RigidDiskBlock and struct PartitionBlock in
//! include/uapi/linux/affs_hardblocks.h; the constants below sit next to the
//! offsets they describe instead of being copied around.

use core::ffi::c_void;

/// Bytes of one logical sector used by the RDB format. amiga.c always reads
/// whole 512-byte sectors; the block-size scaling of the format is applied by
/// the parser itself (rdb_BlockBytes), not by the sector source.
pub const SECTOR_LEN: usize = 512;

// struct RigidDiskBlock (include/uapi/linux/affs_hardblocks.h). The parser
// indexes the sector buffer directly and never dereferences a struct pointer,
// so unaligned images are safe.
const RDB_ID_OFF: usize = 0;
const RDB_SUMMED_LONGS_OFF: usize = 4;
const RDB_BLOCK_BYTES_OFF: usize = 16;
const RDB_PARTITION_LIST_OFF: usize = 28;
const RDB_CYL_BLOCKS_OFF: usize = 144;

// struct PartitionBlock (include/uapi/linux/affs_hardblocks.h).
const PB_ID_OFF: usize = 0;
const PB_SUMMED_LONGS_OFF: usize = 4;
const PB_NEXT_OFF: usize = 16;
const PB_ENVIRONMENT_OFF: usize = 128;

// DosEnvVec indexes inside pb_Environment (block/partitions/amiga.c).
const NR_HD: usize = 3;
const NR_SECT: usize = 5;
const LO_CYL: usize = 9;
const HI_CYL: usize = 10;
const ENV_SPB: usize = 4;
const ENV_RES: usize = 6;
const ENV_DOSTYPE: usize = 16;

/// id of the RigidDiskBlock magic, IDNAME_RIGIDDISK ("RDSK").
const IDNAME_RIGIDDISK: u32 = 0x5244_534B;
/// id of the partition-block magic, IDNAME_PARTITION ("PART").
const IDNAME_PARTITION: u32 = 0x5041_5254;
/// Number of RDB blocks amiga.c scans before giving up (RDB_ALLOCATION_LIMIT).
const RDB_ALLOCATION_LIMIT: u64 = 16;
/// Maximum number of partitions in the pb_Next chain (amiga.c runs part <= 16).
const MAX_PARTS: u32 = 16;

// Diagnostic message kinds, in the order amiga.c would print them. The parser
// never prints: the C shim replays these with the kernel pr_* formats, which
// keeps dmesg byte-identical to the C parser. Unused fields are zero.
/// Sector could not be read while scanning for the RDB block.
pub const MSG_RDB_READ_FAIL: u32 = 1;
/// Checksum only matches after the 0xdc word was zeroed.
pub const MSG_TRASHED: u32 = 2;
/// RDB block has a bad checksum.
pub const MSG_BAD_CSUM: u32 = 3;
/// Partition block number overflows u64 when scaled by blksize.
pub const MSG_OVF_PART_BLOCK: u32 = 4;
/// Sector could not be read in the partition chain.
pub const MSG_PART_READ_FAIL: u32 = 5;
/// heads * sectors overflows u32.
pub const MSG_HS_OV: u32 = 6;
/// cylblk is larger than rdb_CylBlocks (warning only).
pub const MSG_CYL_WARN: u32 = 7;
/// cylblk * blksize overflows u32.
pub const MSG_BPC_OV: u32 = 8;
/// Partition end exceeds u32 (warning only).
pub const MSG_NEED_64: u32 = 9;
/// start + size overflows u64, partition skipped.
pub const MSG_NEED_LBD: u32 = 10;

/// One partition the caller must register with put_partition().
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// Slot number (1..16) at which the caller stores the partition.
    pub number: i32,
    /// First sector of the partition, in 512-byte sectors.
    pub from: u64,
    /// Length in 512-byte sectors.
    pub size: u64,
    /// Raw bytes of pb_Environment[16], the AmigaDOS dostype tag.
    pub dostype: [u8; 4],
    /// pb_Environment[6], printed as "(res %d ..." by the caller.
    pub res: i32,
    /// pb_Environment[4], printed as "... spb %d)" by the caller.
    pub spb: i32,
}

/// One diagnostic message the C shim must print, in scan order.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Msg {
    /// MSG_* kind.
    pub kind: u32,
    /// The partition index for messages that carry one.
    pub p: u32,
    /// First u64 parameter (block number, cylinder product, start sector).
    pub a: u64,
    /// Second u64 parameter (rdb_CylBlocks, end sector).
    pub b: u64,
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

/// Collects diagnostics in print order; the caller decides how to store them.
pub struct MsgWriter<'a> {
    buf: &'a mut [Msg],
    len: usize,
    full: bool,
}

impl<'a> MsgWriter<'a> {
    /// Creates a writer over a caller-owned buffer.
    pub fn new(buf: &'a mut [Msg]) -> Self {
        Self {
            buf,
            len: 0,
            full: false,
        }
    }

    /// Number of messages written so far.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when a message had to be dropped; the caller must treat the parse
    /// as failed rather than silently losing dmesg lines.
    pub fn is_full(&self) -> bool {
        self.full
    }

    /// Appends one message, dropping it if the caller's buffer is full.
    fn push(&mut self, m: Msg) {
        if self.len < self.buf.len() {
            self.buf[self.len] = m;
            self.len += 1;
        } else {
            self.full = true;
        }
    }
}

fn be32(s: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([s[off], s[off + 1], s[off + 2], s[off + 3]])
}

/// amiga.c's checksum_block(): plain u32 sum of the big-endian words,
/// wrapping like the C unsigned arithmetic.
fn checksum_block(m: &[u8], size: u32) -> u32 {
    let mut sum: u32 = 0;
    for i in 0..size {
        sum = sum.wrapping_add(be32(m, (i * 4) as usize));
    }
    sum
}

/// What the RDB block at the end of the scan told us; the pp_buf header and
/// the partition chain both depend on these three words.
struct Rdb {
    blksize: u32,
    partition_list: u32,
    cyl_blocks: u32,
}

/// Parses an Amiga RDB partition table.
///
/// Returns 1 when the disk carries an RDB we own (at least one partition was
/// registered), 0 when it does not (the caller tries the next parser), -1 when
/// a sector could not be read, mirroring amiga_partition()'s return values.
/// On any return, `msgs` holds the pr_err/pr_warn diagnostics amiga.c would
/// have printed, in print order, and `rdb_found`/`blksize_out` tell the
/// caller whether and how to write the " RDSK (%d)" pp_buf text.
pub fn parse<R: SectorReader>(
    rd: &mut R,
    w: &mut Writer<'_>,
    msgs: &mut MsgWriter<'_>,
    rdb_found: &mut bool,
    blksize_out: &mut u32,
) -> i32 {
    let mut res: i32 = 0;
    let mut rdb: Option<Rdb> = None;

    for blk in 0..RDB_ALLOCATION_LIMIT {
        let mut sec = [0u8; SECTOR_LEN];
        match rd.read(blk) {
            Some(d) => sec.copy_from_slice(d),
            None => {
                msgs.push(Msg {
                    kind: MSG_RDB_READ_FAIL,
                    p: 0,
                    a: blk,
                    b: 0,
                });
                return -1;
            }
        }
        if be32(&sec, RDB_ID_OFF) != IDNAME_RIGIDDISK {
            continue;
        }
        let summed = be32(&sec, RDB_SUMMED_LONGS_OFF) & 0x7F;
        if checksum_block(&sec, summed) != 0 {
            // Try again with 0xdc..0xdf zeroed; Windows may have trashed
            // that word (amiga.c).
            sec[0xdc..0xe0].fill(0);
            if checksum_block(&sec, summed) != 0 {
                msgs.push(Msg {
                    kind: MSG_BAD_CSUM,
                    p: 0,
                    a: blk,
                    b: 0,
                });
                continue;
            }
            msgs.push(Msg {
                kind: MSG_TRASHED,
                p: 0,
                a: blk,
                b: 0,
            });
        }
        rdb = Some(Rdb {
            blksize: be32(&sec, RDB_BLOCK_BYTES_OFF) / 512,
            partition_list: be32(&sec, RDB_PARTITION_LIST_OFF),
            cyl_blocks: be32(&sec, RDB_CYL_BLOCKS_OFF),
        });
        break;
    }

    let Some(rdb) = rdb else {
        return 0;
    };
    *rdb_found = true;
    *blksize_out = rdb.blksize;

    let mut next: u32 = rdb.partition_list;
    let mut part: u32 = 1;
    let mut slot: i32 = 1;

    while (next as i32) > 0 && part <= MAX_PARTS {
        let p = part;
        part += 1;

        // check_mul_overflow semantics: the wrapped product is the value the
        // message prints when the check fires.
        let (blk, mul_ovf) = (next as u64).overflowing_mul(rdb.blksize as u64);
        if mul_ovf {
            msgs.push(Msg {
                kind: MSG_OVF_PART_BLOCK,
                p,
                a: blk,
                b: 0,
            });
            break;
        }
        let mut sec = [0u8; SECTOR_LEN];
        match rd.read(blk) {
            Some(d) => sec.copy_from_slice(d),
            None => {
                msgs.push(Msg {
                    kind: MSG_PART_READ_FAIL,
                    p: 0,
                    a: blk,
                    b: 0,
                });
                res = -1;
                break;
            }
        }
        next = be32(&sec, PB_NEXT_OFF);
        if be32(&sec, PB_ID_OFF) != IDNAME_PARTITION {
            continue;
        }
        if checksum_block(&sec, be32(&sec, PB_SUMMED_LONGS_OFF) & 0x7F) != 0 {
            continue;
        }

        let nr_hd = be32(&sec, PB_ENVIRONMENT_OFF + NR_HD * 4);
        let nr_sect = be32(&sec, PB_ENVIRONMENT_OFF + NR_SECT * 4);
        let (cylblk, hs_ovf) = nr_hd.overflowing_mul(nr_sect);
        if hs_ovf {
            // amiga.c prints the wrapped product here: check_mul_overflow
            // leaves it in cylblk, which is what the message formats.
            msgs.push(Msg {
                kind: MSG_HS_OV,
                p: 0,
                a: cylblk as u64,
                b: 0,
            });
            continue;
        }
        if cylblk > rdb.cyl_blocks {
            msgs.push(Msg {
                kind: MSG_CYL_WARN,
                p: 0,
                a: cylblk as u64,
                b: rdb.cyl_blocks as u64,
            });
        }
        let (cylblk, bpc_ovf) = cylblk.overflowing_mul(rdb.blksize);
        if bpc_ovf {
            msgs.push(Msg {
                kind: MSG_BPC_OV,
                p,
                a: 0,
                b: 0,
            });
            continue;
        }
        let lo_cyl = be32(&sec, PB_ENVIRONMENT_OFF + LO_CYL * 4);
        let start = (lo_cyl as u64).wrapping_mul(cylblk as u64);
        let hi_cyl = be32(&sec, PB_ENVIRONMENT_OFF + HI_CYL * 4);
        // u64 wrap on purpose: amiga.c casts hi_cyl to u64 before the
        // subtraction, so hi_cyl < lo_cyl underflows exactly like here.
        let nr_sects = (hi_cyl as u64)
            .wrapping_sub(lo_cyl as u64)
            .wrapping_add(1)
            .wrapping_mul(cylblk as u64);
        if nr_sects == 0 {
            continue;
        }
        let end = start.wrapping_add(nr_sects);
        if end > u32::MAX as u64 {
            msgs.push(Msg {
                kind: MSG_NEED_64,
                p,
                a: start,
                b: end,
            });
        }
        let (end_wrapped, add_ovf) = start.overflowing_add(nr_sects);
        if add_ovf {
            // amiga.c prints the wrapped end here: check_add_overflow
            // leaves it in end_sect, which is what the message formats.
            msgs.push(Msg {
                kind: MSG_NEED_LBD,
                p,
                a: start,
                b: end_wrapped,
            });
            continue;
        }
        let dostype = be32(&sec, PB_ENVIRONMENT_OFF + ENV_DOSTYPE * 4).to_be_bytes();
        w.push(Entry {
            number: slot,
            from: start,
            size: nr_sects,
            dostype,
            res: be32(&sec, PB_ENVIRONMENT_OFF + ENV_RES * 4) as i32,
            spb: be32(&sec, PB_ENVIRONMENT_OFF + ENV_SPB * 4) as i32,
        });
        slot += 1;
        res = 1;
    }
    res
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
        // buf is SECTOR_LEN writable bytes, per the rust_amiga_parse contract.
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
/// cap writable Entry slots, msgs to msg_cap writable Msg slots, and
/// out_len/msg_len/rdb_found/blksize_out must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_amiga_parse(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    out: *mut Entry,
    cap: i32,
    msgs: *mut Msg,
    msg_cap: i32,
    out_len: *mut usize,
    msg_len: *mut usize,
    rdb_found: *mut bool,
    blksize_out: *mut u32,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
    if out.is_null()
        || msgs.is_null()
        || out_len.is_null()
        || msg_len.is_null()
        || rdb_found.is_null()
        || blksize_out.is_null()
        || cap <= 0
        || msg_cap <= 0
    {
        return 0;
    }

    let mut rd = CReader {
        ctx,
        read,
        buf: [0; SECTOR_LEN],
    };
    // SAFETY: the caller guarantees out points to cap writable Entry slots
    // and msgs to msg_cap writable Msg slots, per the function contract.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
    let msg_slice = unsafe { core::slice::from_raw_parts_mut(msgs, msg_cap as usize) };
    let mut w = Writer::new(out_slice);
    let mut mw = MsgWriter::new(msg_slice);
    let mut found = false;
    let mut blksize = 0u32;
    let ret = parse(&mut rd, &mut w, &mut mw, &mut found, &mut blksize);
    // SAFETY: the out pointers are valid, per the function contract.
    unsafe {
        *out_len = w.len();
        *msg_len = mw.len();
        *rdb_found = found;
        *blksize_out = blksize;
    }
    if w.is_full() || mw.is_full() {
        return -3;
    }
    ret
}
