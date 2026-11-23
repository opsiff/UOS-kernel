// SPDX-License-Identifier: GPL-2.0
//! EFI GUID Partition Table (GPT) parser.
//!
//! The rules mirror block/partitions/efi.c one for one; comments only record
//! why a rule exists or where behaviour is subtle. On-disk fields are decoded
//! straight from the sector bytes with from_le_bytes, so no C struct layout
//! is mapped here. The GPT header and partition entry array are owned
//! buffers from the caller's allocator, exactly like the kmalloc calls in
//! efi.c.

use core::ffi::c_void;

use kernel::algo::crc32table::crc32_le_base;
use kernel::efi_guid::{efi_guid_to_str, efi_guidcmp, EfiGuid};

/// Bytes of one logical sector used by the GPT format. Both sides always
/// read 512-byte units; larger logical blocks are handled by the scale
/// factor the caller passes in.
pub const SECTOR_LEN: usize = 512;

// efi.h constants.
const MSDOS_MBR_SIGNATURE: u16 = 0xaa55;
const EFI_PMBR_OSTYPE_EFI_GPT: u8 = 0xee;
const GPT_MBR_PROTECTIVE: i32 = 1;
const GPT_MBR_HYBRID: i32 = 2;
const GPT_HEADER_SIGNATURE: u64 = 0x5452415020494645;
const GPT_PRIMARY_PARTITION_TABLE_LBA: u64 = 1;
/// sizeof(gpt_entry): the only entry size the C parser accepts.
const GPT_ENTRY_SIZE: u32 = 128;
/// sizeof(gpt_header) without the trailing reserved2 area.
const GPT_HEADER_SIZE: u32 = 92;

// GUIDs from efi.h, in the mixed-endian byte form the EFI_GUID() macro
// produces. GPT stores GUIDs on disk in exactly this byte order, so the
// comparison is a plain 16-byte compare on both sides.
const NULL_GUID: EfiGuid = EfiGuid([0; 16]);
const PARTITION_LINUX_RAID_GUID: EfiGuid = EfiGuid([
    0x0f, 0x88, 0x9d, 0xa1, 0xfc, 0x05, 0x3b, 0x4d, 0xa0, 0x06, 0x74, 0x3f, 0x0f, 0x84, 0x91, 0x1e,
]);

/// ADDPART_FLAG_RAID from block/blk.h.
pub const ADDPART_FLAG_RAID: i32 = 1;

// gpt_header field offsets, from the packed struct in efi.h.
const HDR_SIGNATURE: usize = 0;
const HDR_HEADER_SIZE: usize = 12;
const HDR_CRC32: usize = 16;
const HDR_MY_LBA: usize = 24;
const HDR_ALTERNATE_LBA: usize = 32;
const HDR_FIRST_USABLE: usize = 40;
const HDR_LAST_USABLE: usize = 48;
const HDR_DISK_GUID: usize = 56;
const HDR_ENTRY_LBA: usize = 72;
const HDR_NUM_ENTRIES: usize = 80;
const HDR_ENTRY_SIZE: usize = 84;
const HDR_ENTRY_CRC32: usize = 88;

// gpt_entry field offsets, from the packed struct in efi.h.
const ENTRY_TYPE_GUID: usize = 0;
const ENTRY_UNIQUE_GUID: usize = 16;
const ENTRY_START_LBA: usize = 32;
const ENTRY_END_LBA: usize = 40;
const ENTRY_NAME: usize = 56;

// legacy_mbr and gpt_mbr_record offsets, from the packed structs in efi.h.
const MBR_RECORD_BASE: usize = 446;
const MBR_RECORD_LEN: usize = 16;
const MBR_RECORD_OS_TYPE: usize = 4;
const MBR_RECORD_START_LBA: usize = 8;
const MBR_SIGNATURE: usize = 510;

/// One partition as the caller wants it. The number is the slot index
/// (1-based), and from/size are already scaled to 512-byte units by the
/// parser so the caller stores them unchanged.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// Slot index (1-based) this partition is stored at.
    pub number: u32,
    /// First sector of the partition, in 512-byte units.
    pub from: u64,
    /// Length in 512-byte sectors.
    pub size: u64,
    /// ADDPART_FLAG_* bits.
    pub flags: i32,
    /// Partition unique GUID as %pUl text, NUL terminated.
    pub uuid: [u8; 37],
    /// Partition name converted to 7-bit ASCII, NUL terminated.
    pub volname: [u8; 64],
    /// Whether uuid/volname carry meta info worth exporting.
    pub has_info: u8,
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

    /// True when an entry had to be dropped; the caller must treat the
    /// parse as failed rather than silently losing partitions.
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

/// Callbacks and fixed parameters the C shim provides. The values come from
/// the block device: queue_logical_block_size, get_capacity and
/// bdev_nr_bytes of the gendisk, plus KMALLOC_MAX_SIZE for the size cap
/// efi.c enforces.
pub struct ParseParams {
    /// queue_logical_block_size() / 512: scale between 512-byte units and
    /// device sectors.
    pub scale: u64,
    /// queue_logical_block_size(): header read size and header_size bound.
    pub ssz: u32,
    /// get_capacity(state->disk).
    pub total_sectors: u64,
    /// bdev_nr_bytes / ssz - 1, the last valid header LBA.
    pub last_lba: u64,
    /// KMALLOC_MAX_SIZE, the pt_size cap of is_gpt_valid().
    pub kmalloc_max: u64,
    /// state->limit, the partition table size cap.
    pub limit: i32,
}

/// Heap source for the GPT header and entry array, wrapping the kmalloc
/// and kfree callbacks of the C shim.
pub struct CAlloc {
    ctx: *mut c_void,
    alloc: AllocFn,
    free: FreeFn,
}

/// Allocation callback: kmalloc with the state pointer as context.
pub type AllocFn = unsafe extern "C" fn(ctx: *mut c_void, size: usize) -> *mut u8;
/// Release callback for AllocFn.
pub type FreeFn = unsafe extern "C" fn(ctx: *mut c_void, p: *mut u8);

impl CAlloc {
    /// Wraps a caller-provided allocator.
    pub fn new(ctx: *mut c_void, alloc: AllocFn, free: FreeFn) -> Self {
        Self { ctx, alloc, free }
    }

    /// Allocates `size` bytes, returning a null pointer on failure.
    ///
    /// # Safety
    ///
    /// The returned pointer must not be dereferenced beyond `size` bytes,
    /// and must be released with `free_raw`.
    pub unsafe fn alloc_raw(&self, size: usize) -> *mut u8 {
        // SAFETY: forwards the caller contract to the callback.
        unsafe { (self.alloc)(self.ctx, size) }
    }

    /// Releases a pointer from `alloc_raw`.
    ///
    /// # Safety
    ///
    /// `p` must be a pointer returned by `alloc_raw` and not released yet.
    pub unsafe fn free_raw(&self, p: *mut u8) {
        if !p.is_null() {
            // SAFETY: the caller contract.
            unsafe { (self.free)(self.ctx, p) };
        }
    }
}

/// Warning sink, wrapping the pr_warn callback of the C shim. The codes
/// name the exact pr_warn sites of efi.c; the shim owns the strings so the
/// kernel log stays byte for byte what efi.c prints.
pub struct WarnSink {
    ctx: *mut c_void,
    warn: WarnFn,
}

/// Warning callback: (code, a, b) reproduces one pr_warn of efi.c.
pub type WarnFn = unsafe extern "C" fn(ctx: *mut c_void, code: u32, a: u64, b: u64);

// Warning codes, one per pr_warn site of efi.c.
const W_CMP_MY_LBA: u32 = 1;
const W_CMP_ALT_LBA: u32 = 2;
const W_CMP_FIRST: u32 = 3;
const W_CMP_LAST: u32 = 4;
const W_CMP_GUID: u32 = 5;
const W_CMP_NUM: u32 = 6;
const W_CMP_ESIZE: u32 = 7;
const W_CMP_PCRC: u32 = 8;
const W_PALT_END: u32 = 9;
const W_AALT_END: u32 = 10;
const W_USE_PARTED: u32 = 11;
const W_ALT_BAD_USE_PRI: u32 = 12;
const W_PRI_BAD_USE_ALT: u32 = 13;

impl WarnSink {
    /// Wraps a caller-provided warning sink.
    pub fn new(ctx: *mut c_void, warn: WarnFn) -> Self {
        Self { ctx, warn }
    }

    /// Emits one warning with its two value slots.
    pub fn emit(&self, code: u32, a: u64, b: u64) {
        // SAFETY: the callback contract.
        unsafe { (self.warn)(self.ctx, code, a, b) };
    }
}

/// Little-endian u32 at `off`.
fn le32(s: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([s[off], s[off + 1], s[off + 2], s[off + 3]])
}

/// Little-endian u64 at `off`.
fn le64(s: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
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

/// Little-endian u16 at `off`.
fn le16(s: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([s[off], s[off + 1]])
}

/// Stores a little-endian u32 at `off`.
fn store_le32(s: &mut [u8], off: usize, v: u32) {
    s[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// efi_crc32(): crc32_le seeded with ~0 and xored with ~0, the Ethernet
/// polynomial variant the EFI spec mandates.
fn efi_crc32(buf: &[u8]) -> u32 {
    crc32_le_base(!0, buf) ^ !0
}

/// The GUID in a 128-byte entry or header at `off`.
fn guid_at(s: &[u8], off: usize) -> EfiGuid {
    let mut g = [0u8; 16];
    g.copy_from_slice(&s[off..off + 16]);
    EfiGuid(g)
}

/// pmbr_part_valid(): a protective partition record has os_type 0xee and
/// starting_lba 1.
fn pmbr_part_valid(mbr: &[u8], rec: usize) -> i32 {
    let off = MBR_RECORD_BASE + rec * MBR_RECORD_LEN;
    if mbr[off + MBR_RECORD_OS_TYPE] != EFI_PMBR_OSTYPE_EFI_GPT {
        return 0;
    }
    if le32(mbr, off + MBR_RECORD_START_LBA) != GPT_PRIMARY_PARTITION_TABLE_LBA as u32 {
        return 0;
    }
    GPT_MBR_PROTECTIVE
}

/// is_pmbr_valid(): a valid protective or hybrid MBR. `total_sectors` is
/// only used by the size pr_debug of efi.c, which this parser drops like
/// every other pr_debug (they are compiled out unless DEBUG).
fn is_pmbr_valid(mbr: &[u8], total_sectors: u64) -> i32 {
    let _ = total_sectors;
    let mut ret = 0i32;

    if le16(mbr, MBR_SIGNATURE) != MSDOS_MBR_SIGNATURE {
        return ret;
    }
    for i in 0..4 {
        ret = pmbr_part_valid(mbr, i);
        if ret == GPT_MBR_PROTECTIVE {
            break;
        }
    }
    if ret == GPT_MBR_PROTECTIVE {
        for i in 0..4 {
            let os = mbr[MBR_RECORD_BASE + i * MBR_RECORD_LEN + MBR_RECORD_OS_TYPE];
            if os != EFI_PMBR_OSTYPE_EFI_GPT && os != 0x00 {
                ret = GPT_MBR_HYBRID;
            }
        }
    }
    ret
}

/// read_lba(): copies `count` bytes starting at device sector
/// `lba * scale` through the sector reader, in 512-byte units. Returns
/// the number of bytes copied; a short read means the device ended or the
/// I/O failed, exactly like efi.c's read_lba.
fn read_lba<R: SectorReader>(
    rd: &mut R,
    params: &ParseParams,
    lba: u64,
    buffer: &mut [u8],
) -> usize {
    let mut totalreadcount = 0usize;
    let mut n = lba.wrapping_mul(params.scale);

    if lba > params.last_lba {
        return 0;
    }
    let mut count = buffer.len();
    let mut off = 0usize;
    while count > 0 {
        let data = match rd.read(n) {
            Some(d) => d,
            None => break,
        };
        n += 1;
        let copied = if SECTOR_LEN > count {
            count
        } else {
            SECTOR_LEN
        };
        buffer[off..off + copied].copy_from_slice(&data[..copied]);
        off += copied;
        totalreadcount += copied;
        count -= copied;
    }
    totalreadcount
}

/// alloc_read_gpt_entries(): reads `num * esize` bytes of partition
/// entries into an owned buffer. Returns the buffer pointer, or null.
///
/// # Safety
///
/// The returned pointer carries `count` writable bytes owned by the
/// caller and must be released with the allocator.
unsafe fn alloc_read_gpt_entries<R: SectorReader>(
    rd: &mut R,
    params: &ParseParams,
    alloc: &CAlloc,
    hdr: &[u8],
) -> *mut u8 {
    let count = le32(hdr, HDR_NUM_ENTRIES) as usize * le32(hdr, HDR_ENTRY_SIZE) as usize;
    if count == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: the allocator contract.
    let pte = unsafe { alloc.alloc_raw(count) };
    if pte.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: alloc_raw returned count writable bytes.
    let buf = unsafe { core::slice::from_raw_parts_mut(pte, count) };
    if read_lba(rd, params, le64(hdr, HDR_ENTRY_LBA), buf) < count {
        // SAFETY: pte is owned here.
        unsafe { alloc.free_raw(pte) };
        return core::ptr::null_mut();
    }
    pte
}

/// alloc_read_gpt_header(): reads ssz bytes of GPT header into an owned
/// buffer. Returns the buffer pointer, or null.
///
/// # Safety
///
/// The returned pointer carries ssz writable bytes owned by the caller and
/// must be released with the allocator.
unsafe fn alloc_read_gpt_header<R: SectorReader>(
    rd: &mut R,
    params: &ParseParams,
    alloc: &CAlloc,
    lba: u64,
) -> *mut u8 {
    let ssz = params.ssz as usize;
    // SAFETY: the allocator contract.
    let gpt = unsafe { alloc.alloc_raw(ssz) };
    if gpt.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: alloc_raw returned ssz writable bytes.
    let buf = unsafe { core::slice::from_raw_parts_mut(gpt, ssz) };
    if read_lba(rd, params, lba, buf) < ssz {
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return core::ptr::null_mut();
    }
    gpt
}

/// is_gpt_valid(): tests one GPT header and its entry array. On success
/// `out_gpt` and `out_ptes` carry the owned buffers.
///
/// # Safety
///
/// `out_gpt` and `out_ptes` must point to writable pointer slots; the
/// returned pointers are owned by the caller and must be released with the
/// allocator.
unsafe fn is_gpt_valid<R: SectorReader>(
    rd: &mut R,
    params: &ParseParams,
    alloc: &CAlloc,
    lba: u64,
    out_gpt: &mut *mut u8,
    out_ptes: &mut *mut u8,
) -> bool {
    let ssz = params.ssz as usize;
    // SAFETY: contract.
    let gpt = unsafe { alloc_read_gpt_header(rd, params, alloc, lba) };
    if gpt.is_null() {
        return false;
    }
    // SAFETY: alloc_read_gpt_header returned ssz writable bytes.
    let hdr = unsafe { core::slice::from_raw_parts_mut(gpt, ssz) };
    let header_size = le32(hdr, HDR_HEADER_SIZE) as usize;

    if le64(hdr, HDR_SIGNATURE) != GPT_HEADER_SIGNATURE {
        // pr_debug dropped.
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return false;
    }
    if header_size > ssz {
        // pr_debug dropped.
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return false;
    }
    if header_size < GPT_HEADER_SIZE as usize {
        // pr_debug dropped.
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return false;
    }
    let origcrc = le32(hdr, HDR_CRC32);
    store_le32(hdr, HDR_CRC32, 0);
    let crc = efi_crc32(&hdr[..header_size]);
    if crc != origcrc {
        // pr_debug dropped.
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return false;
    }
    store_le32(hdr, HDR_CRC32, origcrc);

    if le64(hdr, HDR_MY_LBA) != lba {
        // pr_debug dropped.
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return false;
    }
    let lastlba = params.last_lba;
    if le64(hdr, HDR_FIRST_USABLE) > lastlba {
        // pr_debug dropped.
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return false;
    }
    if le64(hdr, HDR_LAST_USABLE) > lastlba {
        // pr_debug dropped.
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return false;
    }
    if le64(hdr, HDR_LAST_USABLE) < le64(hdr, HDR_FIRST_USABLE) {
        // pr_debug dropped.
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return false;
    }
    if le32(hdr, HDR_ENTRY_SIZE) != GPT_ENTRY_SIZE {
        // pr_debug dropped.
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return false;
    }
    let pt_size = u64::from(le32(hdr, HDR_NUM_ENTRIES)) * u64::from(le32(hdr, HDR_ENTRY_SIZE));
    if pt_size > params.kmalloc_max {
        // pr_debug dropped.
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return false;
    }
    // SAFETY: hdr is the owned header buffer and stays valid for the call.
    let ptes = unsafe { alloc_read_gpt_entries(rd, params, alloc, hdr) };
    if ptes.is_null() {
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return false;
    }
    // SAFETY: alloc_read_gpt_entries returned pt_size writable bytes.
    let pte_buf = unsafe { core::slice::from_raw_parts_mut(ptes, pt_size as usize) };
    let crc = efi_crc32(pte_buf);
    if crc != le32(hdr, HDR_ENTRY_CRC32) {
        // pr_debug dropped.
        // SAFETY: ptes is owned here.
        unsafe { alloc.free_raw(ptes) };
        // SAFETY: gpt is owned here.
        unsafe { alloc.free_raw(gpt) };
        return false;
    }
    *out_gpt = gpt;
    *out_ptes = ptes;
    true
}

/// compare_gpts(): sanity-checks the primary against the alternate header
/// and emits the pr_warn stream of efi.c when they disagree. Both headers
/// must be non-null, like the C guard.
///
/// # Safety
///
/// `pgpt` and `agpt` must carry ssz readable bytes each.
unsafe fn compare_gpts(pgpt: *mut u8, agpt: *mut u8, ssz: usize, lastlba: u64, warn: &WarnSink) {
    if pgpt.is_null() || agpt.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let p = unsafe { core::slice::from_raw_parts(pgpt, ssz) };
    // SAFETY: caller contract.
    let a = unsafe { core::slice::from_raw_parts(agpt, ssz) };
    let mut error_found = false;

    if le64(p, HDR_MY_LBA) != le64(a, HDR_ALTERNATE_LBA) {
        warn.emit(
            W_CMP_MY_LBA,
            le64(p, HDR_MY_LBA),
            le64(a, HDR_ALTERNATE_LBA),
        );
        error_found = true;
    }
    if le64(p, HDR_ALTERNATE_LBA) != le64(a, HDR_MY_LBA) {
        warn.emit(
            W_CMP_ALT_LBA,
            le64(p, HDR_ALTERNATE_LBA),
            le64(a, HDR_MY_LBA),
        );
        error_found = true;
    }
    if le64(p, HDR_FIRST_USABLE) != le64(a, HDR_FIRST_USABLE) {
        warn.emit(
            W_CMP_FIRST,
            le64(p, HDR_FIRST_USABLE),
            le64(a, HDR_FIRST_USABLE),
        );
        error_found = true;
    }
    if le64(p, HDR_LAST_USABLE) != le64(a, HDR_LAST_USABLE) {
        warn.emit(
            W_CMP_LAST,
            le64(p, HDR_LAST_USABLE),
            le64(a, HDR_LAST_USABLE),
        );
        error_found = true;
    }
    if efi_guidcmp(&guid_at(p, HDR_DISK_GUID), &guid_at(a, HDR_DISK_GUID)) != 0 {
        warn.emit(W_CMP_GUID, 0, 0);
        error_found = true;
    }
    if le32(p, HDR_NUM_ENTRIES) != le32(a, HDR_NUM_ENTRIES) {
        warn.emit(
            W_CMP_NUM,
            u64::from(le32(p, HDR_NUM_ENTRIES)),
            u64::from(le32(a, HDR_NUM_ENTRIES)),
        );
        error_found = true;
    }
    if le32(p, HDR_ENTRY_SIZE) != le32(a, HDR_ENTRY_SIZE) {
        warn.emit(
            W_CMP_ESIZE,
            u64::from(le32(p, HDR_ENTRY_SIZE)),
            u64::from(le32(a, HDR_ENTRY_SIZE)),
        );
        error_found = true;
    }
    if le32(p, HDR_ENTRY_CRC32) != le32(a, HDR_ENTRY_CRC32) {
        warn.emit(
            W_CMP_PCRC,
            u64::from(le32(p, HDR_ENTRY_CRC32)),
            u64::from(le32(a, HDR_ENTRY_CRC32)),
        );
        error_found = true;
    }
    if le64(p, HDR_ALTERNATE_LBA) != lastlba {
        warn.emit(W_PALT_END, le64(p, HDR_ALTERNATE_LBA), lastlba);
        error_found = true;
    }
    if le64(a, HDR_MY_LBA) != lastlba {
        warn.emit(W_AALT_END, le64(a, HDR_MY_LBA), lastlba);
        error_found = true;
    }
    if error_found {
        warn.emit(W_USE_PARTED, 0, 0);
    }
}

/// alternative_gpt_sector(): the fops callback, wrapped by the shim.
pub type AltGptSectorFn = unsafe extern "C" fn(disk: *mut c_void, out: *mut u64) -> i32;

/// find_valid_gpt(): the primary, alternate and PMBR decision chain. On
/// success `out_gpt` and `out_ptes` carry the owned buffers.
///
/// # Safety
///
/// `out_gpt` and `out_ptes` must point to writable pointer slots; the
/// returned pointers are owned by the caller and must be released with the
/// allocator.
unsafe fn find_valid_gpt<R: SectorReader>(
    rd: &mut R,
    params: &ParseParams,
    alloc: &CAlloc,
    warn: &WarnSink,
    force_gpt: bool,
    alt_fn: Option<AltGptSectorFn>,
    disk: *mut c_void,
    out_gpt: &mut *mut u8,
    out_ptes: &mut *mut u8,
) -> bool {
    let mut good_agpt = false;
    let mut pgpt: *mut u8 = core::ptr::null_mut();
    let mut agpt: *mut u8 = core::ptr::null_mut();
    let mut pptes: *mut u8 = core::ptr::null_mut();
    let mut aptes: *mut u8 = core::ptr::null_mut();
    let lastlba = params.last_lba;

    if !force_gpt {
        // The MBR is exactly one sector; efi.c reads it through a
        // kzalloc'd buffer, and the zero tail of a short read is what this
        // stack array reproduces.
        let mut mbr = [0u8; 512];
        read_lba(rd, params, 0, &mut mbr);
        if is_pmbr_valid(&mbr, params.total_sectors) == 0 {
            // SAFETY: nothing allocated yet.
            unsafe {
                alloc.free_raw(pgpt);
                alloc.free_raw(agpt);
                alloc.free_raw(pptes);
                alloc.free_raw(aptes);
            }
            *out_gpt = core::ptr::null_mut();
            *out_ptes = core::ptr::null_mut();
            return false;
        }
        // pr_debug protective/hybrid dropped.
    }

    // SAFETY: out slots are caller-provided pointer slots.
    let good_pgpt = unsafe {
        is_gpt_valid(
            rd,
            params,
            alloc,
            GPT_PRIMARY_PARTITION_TABLE_LBA,
            &mut pgpt,
            &mut pptes,
        )
    };
    if good_pgpt {
        // SAFETY: pgpt is owned here and ssz bytes readable.
        let alt = unsafe {
            le64(
                core::slice::from_raw_parts(pgpt, params.ssz as usize),
                HDR_ALTERNATE_LBA,
            )
        };
        // SAFETY: out slots are caller-provided pointer slots.
        good_agpt = unsafe { is_gpt_valid(rd, params, alloc, alt, &mut agpt, &mut aptes) };
    }
    if !good_agpt && force_gpt {
        // SAFETY: out slots are caller-provided pointer slots.
        good_agpt = unsafe { is_gpt_valid(rd, params, alloc, lastlba, &mut agpt, &mut aptes) };
    }
    if !good_agpt && force_gpt {
        if let Some(f) = alt_fn {
            let mut agpt_sector = 0u64;
            // SAFETY: the callback contract.
            let err = unsafe { f(disk, &mut agpt_sector) };
            if err == 0 {
                // SAFETY: out slots are caller-provided pointer slots.
                good_agpt =
                    unsafe { is_gpt_valid(rd, params, alloc, agpt_sector, &mut agpt, &mut aptes) };
            }
        }
    }

    if !good_pgpt && !good_agpt {
        // SAFETY: all four slots may hold owned buffers here.
        unsafe {
            alloc.free_raw(pgpt);
            alloc.free_raw(agpt);
            alloc.free_raw(pptes);
            alloc.free_raw(aptes);
        }
        *out_gpt = core::ptr::null_mut();
        *out_ptes = core::ptr::null_mut();
        return false;
    }

    // SAFETY: both headers are ssz readable when non-null.
    unsafe { compare_gpts(pgpt, agpt, params.ssz as usize, lastlba, warn) };

    if good_pgpt {
        *out_gpt = pgpt;
        *out_ptes = pptes;
        // SAFETY: the losing pair is owned here.
        unsafe {
            alloc.free_raw(agpt);
            alloc.free_raw(aptes);
        }
        if !good_agpt {
            warn.emit(W_ALT_BAD_USE_PRI, 0, 0);
        }
        return true;
    }
    // good_agpt must be set here, like the C else-if.
    *out_gpt = agpt;
    *out_ptes = aptes;
    // SAFETY: the losing pair is owned here.
    unsafe {
        alloc.free_raw(pgpt);
        alloc.free_raw(pptes);
    }
    warn.emit(W_PRI_BAD_USE_ALT, 0, 0);
    true
}

/// is_pte_valid(): tests one partition entry against the disk size.
fn is_pte_valid(e: &[u8], lastlba: u64) -> bool {
    if efi_guidcmp(&guid_at(e, ENTRY_TYPE_GUID), &NULL_GUID) == 0
        || le64(e, ENTRY_START_LBA) > le64(e, ENTRY_END_LBA)
        || le64(e, ENTRY_START_LBA) > lastlba
        || le64(e, ENTRY_END_LBA) > lastlba
    {
        return false;
    }
    true
}

/// utf16_le_to_7bit(): naively converts UTF-16LE to 7-bit ASCII, exactly
/// the kernel's ctype isprint() range (0x20..0x7e).
fn utf16_le_to_7bit(input: &[u8], out: &mut [u8]) {
    let size = input.len() / 2;
    out[size] = 0;
    for i in 0..size {
        let v = u16::from_le_bytes([input[2 * i], input[2 * i + 1]]);
        let mut c = (v & 0x7f) as u8;
        if c != 0 && !(0x20..=0x7e).contains(&c) {
            c = b'!';
        }
        out[i] = c;
    }
}

/// efi_partition(): the whole scan. Returns 1 on success, 0 when this is
/// not a valid GPT, or -3 when the event buffer overflowed.
pub fn parse<R: SectorReader>(
    rd: &mut R,
    params: &ParseParams,
    alloc: &CAlloc,
    warn: &WarnSink,
    force_gpt: bool,
    alt_fn: Option<AltGptSectorFn>,
    disk: *mut c_void,
    w: &mut Writer<'_>,
) -> i32 {
    let mut gpt: *mut u8 = core::ptr::null_mut();
    let mut ptes: *mut u8 = core::ptr::null_mut();

    // SAFETY: the out slots are writable pointer slots and the returned
    // buffers are owned.
    let ok = unsafe {
        find_valid_gpt(
            rd, params, alloc, warn, force_gpt, alt_fn, disk, &mut gpt, &mut ptes,
        )
    };
    if !ok || gpt.is_null() || ptes.is_null() {
        // SAFETY: the C code frees both slots here, which may be null.
        unsafe {
            alloc.free_raw(gpt);
            alloc.free_raw(ptes);
        }
        return 0;
    }
    // pr_debug valid dropped.

    // SAFETY: gpt carries ssz readable bytes.
    let hdr = unsafe { core::slice::from_raw_parts(gpt, params.ssz as usize) };
    let num = le32(hdr, HDR_NUM_ENTRIES);
    // SAFETY: ptes carries num * 128 readable bytes.
    let pte_buf =
        unsafe { core::slice::from_raw_parts_mut(ptes, num as usize * GPT_ENTRY_SIZE as usize) };
    let limit = params.limit;
    for i in 0..num {
        if i as i64 >= i64::from(limit) - 1 {
            break;
        }
        let e = &pte_buf
            [i as usize * GPT_ENTRY_SIZE as usize..(i as usize + 1) * GPT_ENTRY_SIZE as usize];
        let start = le64(e, ENTRY_START_LBA);
        let size = le64(e, ENTRY_END_LBA) - le64(e, ENTRY_START_LBA) + 1u64;
        if !is_pte_valid(e, params.last_lba) {
            continue;
        }
        let mut entry = Entry {
            number: i + 1,
            from: start * params.scale,
            size: size * params.scale,
            flags: 0,
            uuid: [0; 37],
            volname: [0; 64],
            has_info: 0,
        };
        if efi_guidcmp(&guid_at(e, ENTRY_TYPE_GUID), &PARTITION_LINUX_RAID_GUID) == 0 {
            entry.flags = ADDPART_FLAG_RAID;
        }
        efi_guid_to_str(&guid_at(e, ENTRY_UNIQUE_GUID), &mut entry.uuid);
        // label_max = min(63, 36) = 36, a constant in efi.c.
        utf16_le_to_7bit(&e[ENTRY_NAME..ENTRY_NAME + 72], &mut entry.volname);
        entry.has_info = 1;
        w.push(entry);
    }
    // SAFETY: the buffers are owned here.
    unsafe {
        alloc.free_raw(ptes);
        alloc.free_raw(gpt);
    }
    if w.is_full() {
        return -3;
    }
    1
}

// --- FFI glue -------------------------------------------------------------
//
// The kernel keeps its own state type (parsed_partitions) and sector cache,
// so both are reached through callbacks, exactly like the other partition
// parser shims.

/// Reads one 512-byte sector into `out`; returns false on I/O error.
pub type ReadSectorFn = unsafe extern "C" fn(ctx: *mut c_void, sector: u64, out: *mut u8) -> bool;

struct CReader {
    ctx: *mut c_void,
    read: ReadSectorFn,
    buf: [u8; SECTOR_LEN],
}

impl SectorReader for CReader {
    fn read(&mut self, sector: u64) -> Option<&[u8]> {
        // SAFETY: the callback contract.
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
/// ctx must stay valid for the duration of the call; out must point to cap
/// writable Entry slots; out_len must be a valid pointer. The callbacks
/// must match the contracts of their type aliases.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_efi_parse(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    alloc: Option<AllocFn>,
    free: Option<FreeFn>,
    warn: Option<WarnFn>,
    alt_sector: Option<AltGptSectorFn>,
    disk: *mut c_void,
    force_gpt: bool,
    scale: u64,
    ssz: u32,
    total_sectors: u64,
    last_lba: u64,
    kmalloc_max: u64,
    limit: i32,
    out: *mut Entry,
    cap: i32,
    out_len: *mut usize,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
    let alloc = match (alloc, free) {
        (Some(a), Some(f)) => CAlloc::new(ctx, a, f),
        _ => return 0,
    };
    let warn = match warn {
        Some(f) => WarnSink::new(ctx, f),
        None => return 0,
    };
    if out.is_null() || out_len.is_null() || cap <= 0 || limit <= 0 {
        return 0;
    }
    let params = ParseParams {
        scale,
        ssz,
        total_sectors,
        last_lba,
        kmalloc_max,
        limit,
    };
    let mut rd = CReader {
        ctx,
        read,
        buf: [0; SECTOR_LEN],
    };
    // SAFETY: the caller guarantees out points to cap writable entries and
    // out_len is a valid pointer, per the function contract.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
    let mut w = Writer::new(out_slice);
    let ret = parse(
        &mut rd, &params, &alloc, &warn, force_gpt, alt_sector, disk, &mut w,
    );
    // SAFETY: out_len is valid per the function contract.
    unsafe { *out_len = w.len() };
    ret
}
