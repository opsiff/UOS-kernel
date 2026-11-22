// SPDX-License-Identifier: GPL-2.0
//! AIX LVM partition table parser.
//!
//! The rules mirror block/partitions/aix.c one for one; comments here only
//! record why a rule exists or where behaviour is subtle. Field offsets come
//! from the struct definitions inside aix.c (lvm_rec, vgda, lvd, ppe, pvd);
//! the constants below sit next to the layout they describe instead of being
//! copied around. Unlike the other parsers this one is not registered in the
//! check_part table: it is reached through the MS-DOS parser's AIX hand-off
//! (see msdos_rust_shim.c).

use core::ffi::c_void;

/// Bytes of one logical sector. Every AIX structure is laid out over 512-byte
/// sectors and all lengths are expressed in those units, so there is no
/// block-size scale factor.
pub const SECTOR_LEN: usize = 512;

// Sector 7 layout of struct lvm_rec (aix.c). The numbers are byte offsets
// inside the sector; the parser indexes them directly and never dereferences
// a struct pointer, so unaligned images are safe.
const LVM_REC_VGDA_LEN: usize = 24;
const LVM_REC_VGDA_PSN: usize = 28;
const LVM_REC_PP_SIZE: usize = 46;
const LVM_REC_VERSION: usize = 60;

// struct vgda (aix.c): numlvs is the only field the parser reads.
const VGDA_NUMLVS: usize = 24;

// struct lvd is 32 bytes; the lvd array is read as one sector, so only the
// entries that fit in it are valid (aix.c bounds its scan the same way).
const LVD_LEN: usize = 32;
const LVD_NUM_LPS: usize = 14;
const LVD_MAX: usize = SECTOR_LEN / LVD_LEN;

// struct pvd (aix.c). The pvd is read into a fixed-size struct whose ppe[]
// array holds PVD_PPE_COUNT entries; pp_count is an unvalidated on-disk
// __be16, so the scan is clamped to the array size.
const PVD_PP_COUNT: usize = 16;
const PVD_PSN_PART1: usize = 20;
const PVD_PPE_BASE: usize = 32;
const PVD_PPE_LEN: usize = 32;
const PVD_PPE_COUNT: usize = 1016;

/// Total size of struct pvd in bytes; alloc_pvd() in aix.c reads exactly this
/// many bytes with read_lba().
pub const PVD_SIZE: usize = PVD_PPE_BASE + PVD_PPE_LEN * PVD_PPE_COUNT;

// struct ppe field offsets (32 bytes per entry).
const PPE_LV_IX: usize = 0;
const PPE_LP_IX: usize = 6;

/// LVM_MAXLVS from aix.c.
pub const LVM_MAXLVS: usize = 256;
/// Length of one struct lvname name field.
pub const LVNAME_LEN: usize = 64;
/// Bytes read by alloc_lvn(): LVM_MAXLVS names.
pub const LVNAME_BYTES: usize = LVM_MAXLVS * LVNAME_LEN;

// Event kinds, mirrors the kind constants in aix_rust.h; keep the numbers
// identical.
/// A partition handed to put_partition(), followed by " <name>".
pub const KIND_PART: u8 = 0;
/// A "not contiguous" pr_warn() diagnostic.
pub const KIND_WARN: u8 = 1;
/// " AIX LVM header version %u found".
pub const KIND_HDR_VERSION: u8 = 2;
/// " unsupported AIX LVM version %d found".
pub const KIND_HDR_UNSUPPORTED: u8 = 3;

/// One lv_info entry, mirroring the kzalloc_objs() array of aix.c. The caller
/// must provide the slice zeroed, which reproduces kzalloc_objs().
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LvInfo {
    /// num_lps of the lvd entry (aix.c: pps_per_lv).
    pub pps_per_lv: u16,
    /// ppe entries counted for this LV.
    pub pps_found: u16,
    /// Set when the LV emitted a partition.
    pub lv_is_contiguous: u8,
}

/// One replayable output of the parser. The caller reproduces the pp_buf text
/// and pr_warn() diagnostics of aix.c in this order.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// lv_ix + 1 for part events; unused otherwise.
    pub number: i32,
    /// Part events: start sector. Header events: the lvm_rec version.
    pub from: u64,
    /// Part events: length in 512-byte sectors.
    pub size: u64,
    /// One of KIND_*.
    pub kind: u8,
    /// LV name for part/warn events. The parser copies the 64 on-disk bytes
    /// and terminates the array, so the caller's "%s" cannot over-read;
    /// aix.c over-reads past the name on images whose name lacks a NUL.
    /// Well-formed names print identically.
    pub name: [u8; LVNAME_LEN + 1],
    /// Warn events: lv_info.pps_found.
    pub pps_found: u16,
}

/// Sector source. Implementations may cache; the parser requires the returned
/// slice to be exactly SECTOR_LEN bytes.
pub trait SectorReader {
    /// Returns the 512-byte sector at 'sector', or None on I/O error.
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

fn push_hdr(w: &mut Writer<'_>, kind: u8, version: u16) {
    w.push(Entry {
        number: 0,
        from: version as u64,
        size: 0,
        kind,
        name: [0; LVNAME_LEN + 1],
        pps_found: 0,
    });
}

fn push_part(w: &mut Writer<'_>, number: i32, from: u64, size: u64, name: &[u8]) {
    let mut e = Entry {
        number,
        from,
        size,
        kind: KIND_PART,
        name: [0; LVNAME_LEN + 1],
        pps_found: 0,
    };

    e.name[..LVNAME_LEN].copy_from_slice(name);
    w.push(e);
}

fn push_warn(w: &mut Writer<'_>, name: &[u8], pps_found: u16) {
    let mut e = Entry {
        number: 0,
        from: 0,
        size: 0,
        kind: KIND_WARN,
        name: [0; LVNAME_LEN + 1],
        pps_found,
    };

    e.name[..LVNAME_LEN].copy_from_slice(name);
    w.push(e);
}

/// read_lba() from aix.c: copies whole 512-byte sectors starting at 'lba'
/// into 'buf', stopping at the first read error, and returns the number of
/// bytes copied. The pre-check is the C guard
/// 'lba + count / 512 > get_capacity() - 1', so a short return must be
/// treated as a failed read, exactly like alloc_lvn() and alloc_pvd() do.
fn read_lba<R: SectorReader>(rd: &mut R, capacity: u64, lba: u64, buf: &mut [u8]) -> usize {
    let count = buf.len();

    if lba + (count as u64) / 512 > capacity.wrapping_sub(1) {
        return 0;
    }
    let mut total = 0usize;
    let mut l = lba;
    let mut rest = buf;
    while !rest.is_empty() {
        // C: int copied = 512; if (copied > count) copied = count;
        let copied = if 512 < rest.len() { 512 } else { rest.len() };
        match rd.read(l) {
            Some(d) => {
                rest[..copied].copy_from_slice(&d[..copied]);
                rest = &mut rest[copied..];
                total += copied;
                l += 1;
            }
            None => break,
        }
    }
    total
}

/// The ppe walk of aix_partition(). Emits partition events for contiguous LVs
/// and records lv_is_contiguous for the warning pass that follows.
fn parse_pvd(
    pvd: &[u8],
    nbuf: &[u8],
    lvip: &mut [LvInfo],
    limit: usize,
    pp_blocks_size: u32,
    w: &mut Writer<'_>,
    ret: &mut i32,
) {
    // pp_count is an unvalidated on-disk __be16; clamp the scan to the ppe
    // array size to avoid walking past the allocation.
    let mut numpps = be16(pvd, PVD_PP_COUNT) as usize;
    let psn_part1 = be32(pvd, PVD_PSN_PART1) as i32;

    if numpps > PVD_PPE_COUNT {
        numpps = PVD_PPE_COUNT;
    }
    let mut cur_lv_ix: u32 = u32::MAX; // C: int cur_lv_ix = -1
    let mut next_lp_ix: i32 = 1;
    for i in 0..numpps {
        let ppe = &pvd[PVD_PPE_BASE + i * PVD_PPE_LEN..PVD_PPE_BASE + (i + 1) * PVD_PPE_LEN];
        let lp_ix = be16(ppe, PPE_LP_IX) as i32;

        if lp_ix == 0 {
            next_lp_ix = 1;
            continue;
        }
        // C: unsigned int lv_ix = be16_to_cpu(p->lv_ix) - 1, so an on-disk 0
        // wraps to UINT_MAX and trips the limit check below.
        let lv_ix = (be16(ppe, PPE_LV_IX) as u32).wrapping_sub(1);
        if lv_ix >= limit as u32 {
            cur_lv_ix = u32::MAX;
            continue;
        }
        let li = &mut lvip[lv_ix as usize];
        li.pps_found = li.pps_found.wrapping_add(1);
        if lp_ix == 1 {
            cur_lv_ix = lv_ix;
            next_lp_ix = 1;
        } else if lv_ix != cur_lv_ix || lp_ix != next_lp_ix {
            next_lp_ix = 1;
            continue;
        }
        if lp_ix == li.pps_per_lv as i32 {
            // C computes both operands in u32 (the int operand is converted
            // by the usual arithmetic conversions), so they wrap.
            let from = ((i as i32 + 1 - lp_ix) as u32)
                .wrapping_mul(pp_blocks_size)
                .wrapping_add(psn_part1 as u32);
            let size = (li.pps_per_lv as u32).wrapping_mul(pp_blocks_size);

            push_part(
                w,
                (lv_ix + 1) as i32,
                from as u64,
                size as u64,
                &nbuf[lv_ix as usize * LVNAME_LEN..(lv_ix as usize + 1) * LVNAME_LEN],
            );
            li.lv_is_contiguous = 1;
            *ret = 1;
            next_lp_ix = 1;
        } else {
            next_lp_ix += 1;
        }
    }
}

/// Parses an AIX LVM label, mirroring aix_partition()'s return values: 1 when
/// at least one logical volume was emitted, 0 otherwise (read errors and
/// unsupported versions fall through to 0, never -1).
///
/// 'lvip' must be provided zeroed and is sized by 'limit'; None reproduces a
/// kzalloc_objs() failure, where aix.c returns 0 after the header text. 'lvn'
/// and 'pvd' are the scratch buffers aix.c allocates with alloc_lvn() and
/// alloc_pvd(); None reproduces an allocation or short-read failure of the
/// corresponding C call.
pub fn parse<R: SectorReader>(
    rd: &mut R,
    capacity: u64,
    limit: i32,
    lvip: Option<&mut [LvInfo]>,
    lvn: Option<&mut [u8]>,
    pvd: Option<&mut [u8]>,
    w: &mut Writer<'_>,
) -> i32 {
    let limit = limit as usize;
    let mut ret: i32 = 0;
    let mut pp_blocks_size: u32 = 0;
    let mut vgda_sector: u32 = 0;
    let mut vgda_len: u32 = 0;
    let mut numlvs: i32 = 0;

    // Sector 7 carries the lvm_rec. The MS-DOS hand-off already checked the
    // AIX magic, the slot conditions and "_LVM", so only the version is
    // inspected here, as in C.
    match rd.read(7) {
        Some(d) => {
            let mut sec7 = [0u8; SECTOR_LEN];

            sec7.copy_from_slice(d);
            let version = be16(&sec7, LVM_REC_VERSION);
            if version == 1 {
                let pp_size_log2 = be16(&sec7, LVM_REC_PP_SIZE);

                // C: 1 << pp_size_log2 in int. x86 masks the count to
                // five bits; wrapping_shl reproduces that, so a bogus
                // on-disk log2 cannot shift out of range.
                pp_blocks_size = 1u32.wrapping_shl(pp_size_log2 as u32) / 512;
                push_hdr(w, KIND_HDR_VERSION, version);
                vgda_len = be32(&sec7, LVM_REC_VGDA_LEN);
                vgda_sector = be32(&sec7, LVM_REC_VGDA_PSN);
            } else {
                push_hdr(w, KIND_HDR_UNSUPPORTED, version);
            }
        }
        None => {}
    }

    // struct vgda at vgda_sector carries numlvs. C reads it before the
    // kzalloc_objs() below, so a beyond-EOD vgda_sector still sets
    // access_beyond_eod in read_part_sector() even when the allocation then
    // fails; keep that order.
    if vgda_sector != 0 {
        if let Some(d) = rd.read(vgda_sector as u64) {
            let mut sec = [0u8; SECTOR_LEN];

            sec.copy_from_slice(d);
            numlvs = be16(&sec, VGDA_NUMLVS) as i32;
        }
    }

    // C: lvip = kzalloc_objs(...); if (!lvip) return 0, after the header
    // text and the vgda read; the caller replays the header text regardless
    // of the return value.
    let lvip = match lvip {
        Some(s) => s,
        None => return 0,
    };

    // The three additions below are u32 in C and wrap there.
    let mut name_buf: Option<&mut [u8]> = None;
    if numlvs != 0 {
        if let Some(d) = rd.read(vgda_sector.wrapping_add(1) as u64) {
            let mut sec = [0u8; SECTOR_LEN];

            sec.copy_from_slice(d);
            // alloc_lvn(): LVM_MAXLVS names at vgda_sector + vgda_len - 33.
            let lba = vgda_sector.wrapping_add(vgda_len).wrapping_sub(33) as u64;

            if let Some(buf) = lvn {
                if read_lba(rd, capacity, lba, buf) == LVNAME_BYTES {
                    // The lvd array was read as a single sector;
                    // only the entries that fit in it are valid.
                    // Bound the scan so an on-disk numlvs larger
                    // than that cannot walk the read buffer out
                    // of bounds.
                    let mut foundlvs = 0i32;
                    let mut i = 0usize;

                    while foundlvs < numlvs && i < limit && i < LVD_MAX {
                        let pps_per_lv = be16(&sec, i * LVD_LEN + LVD_NUM_LPS);

                        lvip[i].pps_per_lv = pps_per_lv;
                        if pps_per_lv != 0 {
                            foundlvs += 1;
                        }
                        i += 1;
                    }
                    name_buf = Some(buf);
                }
            }
            // pvd loops depend on the name array and the lvip entries, so
            // the pvd read only happens when the name read succeeded, as
            // in C (alloc_pvd() is called from inside "if (n)").
            if let Some(nbuf) = name_buf.as_deref() {
                match pvd {
                    Some(pbuf) => {
                        if read_lba(rd, capacity, vgda_sector.wrapping_add(17) as u64, pbuf)
                            == PVD_SIZE
                        {
                            parse_pvd(pbuf, nbuf, lvip, limit, pp_blocks_size, w, &mut ret);
                        }
                    }
                    None => {}
                }
            }
        }
    }

    // Warnings, printed by C after the whole ppe walk. pps_found is only ever
    // set inside the pvd loop, which requires a successful name read, so the
    // gate on name_buf matches C.
    if let Some(nbuf) = name_buf.as_deref() {
        for i in 0..limit {
            let li = &lvip[i];

            if li.pps_found != 0 && li.lv_is_contiguous == 0 {
                push_warn(w, &nbuf[i * LVNAME_LEN..(i + 1) * LVNAME_LEN], li.pps_found);
            }
        }
    }
    ret
}

// --- FFI glue -------------------------------------------------------------
//
// The kernel keeps its own state type (parsed_partitions) and sector cache,
// so both are reached through callbacks, exactly like the MS-DOS parser.
// Keeping this boundary small is what lets the parser above be tested
// byte-for-byte from userspace.

/// Reads one 512-byte sector into 'out'; returns false on I/O error.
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
///
/// ctx/read must stay valid for the duration of the call, out must point to
/// cap writable Entry slots, out_len must be a valid pointer, and lvip, lvn
/// and pvd, when non-NULL, must point to limit LvInfo slots, LVNAME_BYTES
/// bytes and PVD_SIZE bytes of writable memory respectively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_aix_parse(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    capacity: u64,
    limit: i32,
    lvip: *mut LvInfo,
    lvn: *mut u8,
    pvd: *mut u8,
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
    // SAFETY: the caller guarantees lvip points to limit writable LvInfo
    // slots, per the function contract.
    let lvip_slice = if lvip.is_null() {
        None
    } else {
        Some(unsafe { core::slice::from_raw_parts_mut(lvip, limit as usize) })
    };
    // SAFETY: the caller guarantees lvn points to LVNAME_BYTES writable
    // bytes, per the function contract.
    let lvn_slice = if lvn.is_null() {
        None
    } else {
        Some(unsafe { core::slice::from_raw_parts_mut(lvn, LVNAME_BYTES) })
    };
    // SAFETY: the caller guarantees pvd points to PVD_SIZE writable bytes,
    // per the function contract.
    let pvd_slice = if pvd.is_null() {
        None
    } else {
        Some(unsafe { core::slice::from_raw_parts_mut(pvd, PVD_SIZE) })
    };

    let ret = parse(
        &mut rd, capacity, limit, lvip_slice, lvn_slice, pvd_slice, &mut w,
    );
    unsafe { *out_len = w.len() };
    if w.is_full() {
        // Unreachable with the documented cap (one header event, at most
        // PVD_PPE_COUNT part events and at most limit warn events fit in
        // limit + AIX_EVENT_SLACK slots); report it rather than silently
        // dropping partitions.
        return -3;
    }
    ret
}
