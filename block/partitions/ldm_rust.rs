// SPDX-License-Identifier: GPL-2.0
//! Windows Logical Disk Manager (LDM) dynamic disk partition parser.
//!
//! Mirrors block/partitions/ldm.c one for one; comments here only record why
//! a rule exists or where behaviour is subtle.  Field offsets and constants
//! come from block/partitions/ldm.h and the magic numbers in ldm.c.  The
//! parser indexes sector buffers directly and never dereferences a struct
//! pointer, so it needs no LDM headers and can be tested from userspace.
//!
//! # Behaviour parity with ldm.c
//!
//! All on-disk numbers are big endian; the GUIDs of the PRIVHEAD and DSK3
//! records are 36-character ASCII strings (ldm_parse_guid() of old ldm.c,
//! now uuid_parse()), while the DSK4 GUID is 16 raw bytes (import_uuid()).
//! Return values, partition order and every diagnostic line (level, function
//! name and text) match ldm.c.
//!
//! Two deliberate divergences, both on corruption-only paths:
//!
//! * ldm.c reads some fields through raw pointers without bounding them
//!   against the sector or allocation they came from (e.g. a VBLK whose
//!   variable-length fields reach past the 512-byte sector).  Those reads
//!   are unreachable for records that pass ldm.c's own length checks, except
//!   when a record straddles the sector boundary.  The Rust parser treats
//!   such out-of-range reads as a failed parse instead of reading adjacent
//!   folio bytes.
//! * The kmalloc_obj() failures of ldm.c are mirrored with fallible
//!   kernel::alloc::Vec/Box operations and the same "Out of memory."
//!   diagnostics, so the observable OOM behaviour is identical.
//!
//! The C file stays as the CONFIG_RUST=n fallback; the two implementations
//! are mutually exclusive through CONFIG_LDM_PARTITION_RUST.

use core::ffi::{c_char, c_int, c_void};
use core::fmt::{self, Arguments, Write as _};

use kernel::alloc::allocator::Kmalloc;
use kernel::alloc::flags::GFP_KERNEL;
use kernel::alloc::{Box, Vec};

/// Bytes of one logical sector.  All on-disk structures are read through
/// read_part_sector(), which returns whole sectors.
pub const SECTOR_LEN: usize = 512;

// Magic numbers in CPU format (ldm.h).
const MAGIC_VMDB: u32 = 0x564D4442; /* VMDB */
const MAGIC_VBLK: u32 = 0x56424C4B; /* VBLK */
const MAGIC_PRIVHEAD: u64 = 0x5052495648454144; /* PRIVHEAD */
const MAGIC_TOCBLOCK: u64 = 0x544F43424C4F434B; /* TOCBLOCK */

// The defined vblk types (ldm.h).
const VBLK_VOL5: u8 = 0x51; /* Volume, version 5 */
const VBLK_CMP3: u8 = 0x32; /* Component, version 3 */
const VBLK_PRT3: u8 = 0x33; /* Partition, version 3 */
const VBLK_DSK3: u8 = 0x34; /* Disk, version 3 */
const VBLK_DSK4: u8 = 0x44; /* Disk, version 4 */
const VBLK_DGR3: u8 = 0x35; /* Disk Group, version 3 */
const VBLK_DGR4: u8 = 0x45; /* Disk Group, version 4 */

// vblk flags indicating extra information will be present (ldm.h).
const VBLK_FLAG_COMP_STRIPE: u8 = 0x10;
const VBLK_FLAG_PART_INDEX: u8 = 0x08;
const VBLK_FLAG_DGR3_IDS: u8 = 0x08;
const VBLK_FLAG_DGR4_IDS: u8 = 0x08;
const VBLK_FLAG_VOLU_ID1: u8 = 0x08;
const VBLK_FLAG_VOLU_ID2: u8 = 0x20;
const VBLK_FLAG_VOLU_SIZE: u8 = 0x80;
const VBLK_FLAG_VOLU_DRIVE: u8 = 0x02;

// Size of a vblk's static parts (ldm.h).
const VBLK_SIZE_HEAD: i32 = 16;
const VBLK_SIZE_CMP3: i32 = 22; /* Name and version */
const VBLK_SIZE_DGR3: i32 = 12;
const VBLK_SIZE_DGR4: i32 = 44;
const VBLK_SIZE_DSK3: i32 = 12;
const VBLK_SIZE_DSK4: i32 = 45;
const VBLK_SIZE_PRT3: i32 = 28;
const VBLK_SIZE_VOL5: i32 = 58;

/// Size of the LDM database in sectors (= 1 MiB), LDM_DB_SIZE of ldm.h.
const LDM_DB_SIZE: u64 = 2048;

// Offsets of the three private headers relative to the start of the device
// in sectors (ldm.h).  ldm_validate_privheads() zeroes config_start first, so
// the backup headers sit at absolute sectors 1856 and 2047.
const OFF_PRIV1: u64 = 6;
const OFF_PRIV2: u64 = 1856;
const OFF_PRIV3: u64 = 2047;

// Offsets to structures within the LDM Database in sectors (ldm.h).
const OFF_TOCB1: u64 = 1;
const OFF_TOCB2: u64 = 2;
const OFF_TOCB3: u64 = 2045;
const OFF_TOCB4: u64 = 2046;
const OFF_VMDB: u64 = 17;

/// Partition type of the LDM database entry in the MS-DOS label (ldm.h).
const LDM_PARTITION: u8 = 0x42;

/// MSDOS_LABEL_MAGIC from include/linux/msdos_partition.h, stored little
/// endian at offset 0x1FE of sector 0.
const MSDOS_LABEL_MAGIC: u16 = 0xAA55;

/// Offset of the first partition table entry in an MS-DOS label and the
/// stride between entries; sys_ind is byte 4 of each 16-byte entry.
const MSDOS_PARTITION_OFF: usize = 0x1BE;
const MSDOS_PARTITION_LEN: usize = 16;
const MSDOS_SYS_IND: usize = 4;

// The two defined bitmap names in the TOCBLOCK (ldm.h), zero padded to the
// 16-byte field width so strncmp(..., 16) compares like ldm.c.
const TOC_BITMAP1: [u8; 16] = [
    b'c', b'o', b'n', b'f', b'i', b'g', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const TOC_BITMAP2: [u8; 16] = [b'l', b'o', b'g', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Diagnostic levels of ldm.c: ldm_crit(), ldm_error(), ldm_info() and
/// ldm_debug().  The C shim maps them to KERN_CRIT/KERN_ERR/KERN_INFO/
/// KERN_DEBUG and prints them with the ldm.c "level + function + text"
/// format.
#[derive(Clone, Copy)]
pub enum LogLevel {
    /// ldm_crit(): KERN_CRIT.
    Crit = 0,
    /// ldm_error(): KERN_ERR.
    Error = 1,
    /// ldm_info(): KERN_INFO.
    Info = 2,
    /// ldm_debug(): KERN_DEBUG, compiled out unless CONFIG_LDM_DEBUG.
    Debug = 3,
}

/// Diagnostic sink, mirrors _ldm_printk() of ldm.c.  func is the C function
/// name ldm.c's __func__ would have carried, so log lines stay byte
/// identical.  msg is NUL-terminated.
pub trait Logger {
    /// Emits one diagnostic line.
    fn log(&self, level: LogLevel, func: &str, msg: &[u8]);
}

// The C code calls ldm_crit()/ldm_error()/ldm_info()/ldm_debug() macros with
// __func__ and printf arguments.  LogCtx reproduces that surface so the call
// sites below look like the C call sites, and it folds the CONFIG_LDM_DEBUG
// gate of the ldm_debug() macro into one place.
struct LogCtx<'a, L: Logger> {
    sink: &'a L,
    /// CONFIG_LDM_DEBUG; ldm.c compiles ldm_debug() out when it is unset.
    debug: bool,
}

impl<'a, L: Logger> LogCtx<'a, L> {
    fn new(sink: &'a L, debug: bool) -> Self {
        Self { sink, debug }
    }

    fn log(&self, level: LogLevel, func: &str, args: Arguments<'_>) {
        let mut b = FmtBuf::new();
        // FmtBuf never returns Err, so the result can be dropped.
        let _ = b.write_fmt(args);
        self.sink.log(level, func, b.finish());
    }

    /// A message whose text contains raw on-disk bytes, so it cannot go
    /// through Arguments.  msg must be NUL-terminated.
    fn raw(&self, level: LogLevel, func: &str, msg: &[u8]) {
        self.sink.log(level, func, msg);
    }

    fn crit(&self, func: &str, args: Arguments<'_>) {
        self.log(LogLevel::Crit, func, args);
    }

    fn error(&self, func: &str, args: Arguments<'_>) {
        self.log(LogLevel::Error, func, args);
    }

    fn info(&self, func: &str, args: Arguments<'_>) {
        self.log(LogLevel::Info, func, args);
    }

    fn debug(&self, func: &str, args: Arguments<'_>) {
        if self.debug {
            self.log(LogLevel::Debug, func, args);
        }
    }
}

/// Fixed-size formatting buffer for the diagnostics; zero initialised so the
/// message is always NUL-terminated (bytes past len stay zero).
struct FmtBuf {
    buf: [u8; 256],
    len: usize,
}

impl FmtBuf {
    fn new() -> Self {
        Self {
            buf: [0; 256],
            len: 0,
        }
    }

    fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    fn push_bytes(&mut self, s: &[u8]) {
        let n = core::cmp::min(s.len(), self.buf.len() - 1 - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s[..n]);
        self.len += n;
    }

    fn finish(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Write for FmtBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

// Big-endian readers.  All return None on out-of-range access; the callers
// treat that as a failed parse (see the module docs for the divergence).

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn be64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// The little-endian MS-DOS label magic at offset 0x1FE of sector 0.
fn le16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

/// strscpy_pad() of the TOCBLOCK name fields: copy at most len-1 bytes,
/// stopping at the first NUL, and leave the rest zero.
fn strscpy_pad(dst: &mut [u8], src: &[u8]) {
    let max = dst.len() - 1;
    let mut i = 0;
    while i < max && i < src.len() && src[i] != 0 {
        dst[i] = src[i];
        i += 1;
    }
}

/// hex_to_bin() of lib/hexdump.c for the GUID string parser.
fn hex_to_bin(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// uuid_is_valid() + uuid_parse() of lib/uuid.c with the identity uuid_index
/// permutation: parses the 36-character string
/// "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" into its 16 bytes in string order.
/// The LDM GUIDs are stored on disk as such strings (ldm_parse_guid() of old
/// ldm.c), so the bytes land in string order.
fn uuid_parse_str(s: &[u8]) -> Option<[u8; 16]> {
    if s.len() < 36 {
        return None;
    }
    for (i, &c) in s[..36].iter().enumerate() {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            if c != b'-' {
                return None;
            }
        } else if !c.is_ascii_hexdigit() {
            return None;
        }
    }
    // __uuid_parse()'s si[]: the character pairs at these positions form the
    // 16 output bytes in order.
    const SI: [usize; 16] = [0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34];
    let mut out = [0u8; 16];
    for (i, &p) in SI.iter().enumerate() {
        out[i] = (hex_to_bin(s[p])? << 4) | hex_to_bin(s[p + 1])?;
    }
    Some(out)
}

/// uuid_equal() of include/linux/uuid.h: memcmp() of the 16 bytes.
fn uuid_equal(u1: &[u8; 16], u2: &[u8; 16]) -> bool {
    u1 == u2
}

/// import_uuid() of include/linux/uuid.h: raw 16-byte copy.
fn import_uuid(buf: &[u8], off: usize) -> Option<[u8; 16]> {
    buf.get(off..off + 16)?.try_into().ok()
}

// In-memory LDM database structures (ldm.h).  Field order mirrors the C
// structs; nothing here crosses the FFI boundary, so no layout is fixed.

/// struct privhead; offsets and sizes are in sectors.
#[derive(Default)]
struct Privhead {
    ver_major: u16,
    ver_minor: u16,
    logical_disk_start: u64,
    logical_disk_size: u64,
    config_start: u64,
    config_size: u64,
    disk_id: [u8; 16],
}

/// struct tocblock; the database has exactly two bitmaps.
#[derive(Clone, Copy, Default)]
struct Tocblock {
    bitmap1_name: [u8; 16],
    bitmap1_start: u64,
    bitmap1_size: u64,
    bitmap2_name: [u8; 16],
    bitmap2_start: u64,
    bitmap2_size: u64,
}

/// struct vmdb, the database header.
#[derive(Default)]
struct Vmdb {
    ver_major: u16,
    ver_minor: u16,
    vblk_size: u32,
    vblk_offset: u32,
    last_vblk_seq: u32,
}

/// The type-specific payload of a struct vblk, mirroring the union in ldm.h.
///
/// Only the fields ldm.c actually consumes are kept: the Disk disk_id feeds
/// ldm_get_disk_objid() and the Partition start/size/disk_id feed
/// ldm_create_data_partitions().  Every other union member (vblk_comp,
/// vblk_dgrp, vblk_volu and the remaining vblk_disk/vblk_part fields) is
/// parsed by ldm.c, stored, and never read again, so the Rust parser keeps
/// the parsing (and its diagnostics) and discards the values.
enum VblkData {
    /// struct vblk_comp payload: validated, then discarded like ldm.c.
    Comp,
    /// struct vblk_dgrp payload: validated, then discarded like ldm.c.
    Dgrp,
    /// struct vblk_disk; only disk_id is consumed (ldm_get_disk_objid()).
    Disk { disk_id: [u8; 16] },
    /// struct vblk_part; start/size are in sectors and disk_id is the
    /// object id owning the partition (ldm_create_data_partitions()).
    Part {
        /// First sector of the partition.
        start: u64,
        /// Size in sectors.
        size: u64,
        /// The object id of the disk owning this partition.
        disk_id: u64,
    },
    /// struct vblk_volu payload: validated, then discarded like ldm.c.
    Volu,
}

impl Default for VblkData {
    fn default() -> Self {
        Self::Comp
    }
}

/// struct vblk: the generalised VBLK.  The C struct's list_head is replaced
/// by the Vec entries that own these records, and the never-read name field
/// is dropped (ldm.c fills it via ldm_get_vstr() and never reads it back).
struct Vblk {
    obj_id: u64,
    flags: u8,
    ty: u8,
    data: VblkData,
}

impl Default for Vblk {
    fn default() -> Self {
        Self {
            obj_id: 0,
            flags: 0,
            ty: 0,
            data: VblkData::default(),
        }
    }
}

/// struct frag: one fragment of a multi-record VBLK.  data holds the
/// VBLK_SIZE_HEAD head followed by (num - 1) size-VBLK_SIZE_HEAD bodies.
/// f->rec is write-only in ldm.c (the map bookkeeping uses the local rec),
/// so it is not kept.
struct Frag {
    group: u32,
    num: u8,
    map: u8,
    data: Vec<u8, Kmalloc>,
}

/// struct ldmdb: cache of the whole database.  The five list_heads become
/// Vecs; dropping the struct frees the VBLKs like ldm_free_vblks().
#[derive(Default)]
struct Ldmdb {
    ph: Privhead,
    toc: Tocblock,
    vm: Vmdb,
    v_dgrp: Vec<Vblk, Kmalloc>,
    v_disk: Vec<Vblk, Kmalloc>,
    v_volu: Vec<Vblk, Kmalloc>,
    v_comp: Vec<Vblk, Kmalloc>,
    v_part: Vec<Vblk, Kmalloc>,
}

/// One data partition as the caller wants it, mirroring the
/// put_partition() arguments of ldm_create_data_partitions().
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// First sector of the partition on this disk
    /// (logical_disk_start + part->start).
    pub from: u64,
    /// Size in sectors.
    pub size: u64,
}

/// Sector source.  Implementations may cache; the parser requires the
/// returned slice to be exactly SECTOR_LEN bytes.
pub trait SectorReader {
    /// Returns the 512-byte sector at 'sector', or None on I/O error or
    /// beyond-end-of-device, mirroring read_part_sector().
    fn read(&mut self, sector: u64) -> Option<&[u8]>;
}

/// Collects the partitions in the order ldm_create_data_partitions() emits
/// them; the caller decides how to store them.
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

    /// True when an entry had to be dropped; put_partition() drops the
    /// matching partition in ldm.c the same way, so the shim just ignores
    /// this flag and replays the stored entries.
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

fn read_into<R: SectorReader>(rd: &mut R, sector: u64, out: &mut [u8; SECTOR_LEN]) -> bool {
    match rd.read(sector) {
        Some(d) => {
            out.copy_from_slice(d);
            true
        }
        None => false,
    }
}

/// ldm_parse_privhead(): read the LDM Database PRIVHEAD structure.  Returns
/// the parsed privhead, or None when the structure is not a valid PRIVHEAD.
fn ldm_parse_privhead<L: Logger>(data: &[u8], log: &LogCtx<'_, L>) -> Option<Privhead> {
    if be64(data, 0)? != MAGIC_PRIVHEAD {
        log.error(
            "ldm_parse_privhead",
            format_args!("Cannot find PRIVHEAD structure. LDM database is corrupt. Aborting."),
        );
        return None;
    }
    let mut ph = Privhead::default();
    ph.ver_major = be16(data, 0x000C)?;
    ph.ver_minor = be16(data, 0x000E)?;
    ph.logical_disk_start = be64(data, 0x011B)?;
    ph.logical_disk_size = be64(data, 0x0123)?;
    ph.config_start = be64(data, 0x012B)?;
    ph.config_size = be64(data, 0x0133)?;
    // Version 2.11 is Win2k/XP and version 2.12 is Vista.
    let is_vista = ph.ver_major == 2 && ph.ver_minor == 12;
    if !is_vista && (ph.ver_major != 2 || ph.ver_minor != 11) {
        log.error(
            "ldm_parse_privhead",
            format_args!(
                "Expected PRIVHEAD version 2.11 or 2.12, got {}.{}. Aborting.",
                ph.ver_major, ph.ver_minor
            ),
        );
        return None;
    }
    log.debug(
        "ldm_parse_privhead",
        format_args!(
            "PRIVHEAD version {}.{} (Windows {}).",
            ph.ver_major,
            ph.ver_minor,
            if is_vista { "Vista" } else { "2000/XP" }
        ),
    );
    if ph.config_size != LDM_DB_SIZE {
        // Warn the user and continue, carefully.
        log.info(
            "ldm_parse_privhead",
            format_args!(
                "Database is normally {} bytes, it claims to be {} bytes.",
                LDM_DB_SIZE, ph.config_size
            ),
        );
    }
    if ph.logical_disk_size == 0
        || ph.logical_disk_start.wrapping_add(ph.logical_disk_size) > ph.config_start
    {
        log.error(
            "ldm_parse_privhead",
            format_args!("PRIVHEAD disk size doesn't match real disk size"),
        );
        return None;
    }
    match uuid_parse_str(data.get(0x0030..0x0054)?) {
        Some(disk_id) => ph.disk_id = disk_id,
        None => {
            log.error(
                "ldm_parse_privhead",
                format_args!("PRIVHEAD contains an invalid GUID."),
            );
            return None;
        }
    }
    log.debug(
        "ldm_parse_privhead",
        format_args!("Parsed PRIVHEAD successfully."),
    );
    Some(ph)
}

/// Builds one of the two TOCBLOCK bitmap name diagnostics.  ldm.c passes
/// TOC_BITMAPn first and the on-disk name second, so the "is" value is the
/// expected constant and the "should be" value is the disk name.
fn tocblock_name_msg(b: &mut FmtBuf, which: &str, expected: &str, name: &[u8]) {
    b.push_str("TOCBLOCK's ");
    b.push_str(which);
    b.push_str(" bitmap is '");
    b.push_str(expected);
    b.push_str("', should be '");
    let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    b.push_bytes(&name[..end]);
    b.push_str("'.");
}

/// ldm_parse_tocblock(): read the LDM Database TOCBLOCK structure.  The
/// bitmap_start/size values are not range-checked here; that happens in
/// ldm_validate_tocblocks().
fn ldm_parse_tocblock<L: Logger>(data: &[u8], log: &LogCtx<'_, L>) -> Option<Tocblock> {
    if be64(data, 0)? != MAGIC_TOCBLOCK {
        log.crit(
            "ldm_parse_tocblock",
            format_args!("Cannot find TOCBLOCK, database may be corrupt."),
        );
        return None;
    }
    let mut toc = Tocblock::default();
    strscpy_pad(&mut toc.bitmap1_name, data.get(0x24..0x34)?);
    toc.bitmap1_start = be64(data, 0x2E)?;
    toc.bitmap1_size = be64(data, 0x36)?;
    if toc.bitmap1_name != TOC_BITMAP1 {
        let mut b = FmtBuf::new();
        tocblock_name_msg(&mut b, "first", "config", &toc.bitmap1_name);
        log.raw(LogLevel::Crit, "ldm_parse_tocblock", b.finish());
        return None;
    }
    strscpy_pad(&mut toc.bitmap2_name, data.get(0x46..0x56)?);
    toc.bitmap2_start = be64(data, 0x50)?;
    toc.bitmap2_size = be64(data, 0x58)?;
    if toc.bitmap2_name != TOC_BITMAP2 {
        let mut b = FmtBuf::new();
        tocblock_name_msg(&mut b, "second", "log", &toc.bitmap2_name);
        log.raw(LogLevel::Crit, "ldm_parse_tocblock", b.finish());
        return None;
    }
    log.debug(
        "ldm_parse_tocblock",
        format_args!("Parsed TOCBLOCK successfully."),
    );
    Some(toc)
}

/// ldm_parse_vmdb(): read the LDM Database VMDB structure.  The *_seq values
/// are range-checked later in ldm_validate_vmdb().
fn ldm_parse_vmdb<L: Logger>(data: &[u8], log: &LogCtx<'_, L>) -> Option<Vmdb> {
    if be32(data, 0)? != MAGIC_VMDB {
        log.crit(
            "ldm_parse_vmdb",
            format_args!("Cannot find the VMDB, database may be corrupt."),
        );
        return None;
    }
    let mut vm = Vmdb::default();
    vm.ver_major = be16(data, 0x12)?;
    vm.ver_minor = be16(data, 0x14)?;
    if vm.ver_major != 4 || vm.ver_minor != 10 {
        log.error(
            "ldm_parse_vmdb",
            format_args!(
                "Expected VMDB version 4.10, got {}.{}. Aborting.",
                vm.ver_major, vm.ver_minor
            ),
        );
        return None;
    }
    vm.vblk_size = be32(data, 0x08)?;
    if vm.vblk_size == 0 {
        log.error("ldm_parse_vmdb", format_args!("Illegal VBLK size"));
        return None;
    }
    vm.vblk_offset = be32(data, 0x0C)?;
    vm.last_vblk_seq = be32(data, 0x04)?;
    log.debug("ldm_parse_vmdb", format_args!("Parsed VMDB successfully."));
    Some(vm)
}

/// ldm_compare_privheads(): true when both privheads are identical.
fn ldm_compare_privheads(ph1: &Privhead, ph2: &Privhead) -> bool {
    ph1.ver_major == ph2.ver_major
        && ph1.ver_minor == ph2.ver_minor
        && ph1.logical_disk_start == ph2.logical_disk_start
        && ph1.logical_disk_size == ph2.logical_disk_size
        && ph1.config_start == ph2.config_start
        && ph1.config_size == ph2.config_size
        && uuid_equal(&ph1.disk_id, &ph2.disk_id)
}

/// ldm_compare_tocblocks(): true when both tocblocks are identical.
fn ldm_compare_tocblocks(toc1: &Tocblock, toc2: &Tocblock) -> bool {
    toc1.bitmap1_start == toc2.bitmap1_start
        && toc1.bitmap1_size == toc2.bitmap1_size
        && toc1.bitmap2_start == toc2.bitmap2_start
        && toc1.bitmap2_size == toc2.bitmap2_size
        && toc1.bitmap1_name == toc2.bitmap1_name
        && toc1.bitmap2_name == toc2.bitmap2_name
}

/// ldm_validate_privheads(): read and compare the primary privhead with its
/// backups.  Returns the validated primary privhead.
fn ldm_validate_privheads<R: SectorReader, L: Logger>(
    rd: &mut R,
    capacity: u64,
    log: &LogCtx<'_, L>,
) -> Option<Privhead> {
    const OFF: [u64; 3] = [OFF_PRIV1, OFF_PRIV2, OFF_PRIV3];
    // ldm.c allocates ph[1] and ph[2] with kmalloc_obj(); mirror the two
    // fallible allocations so the OOM exit behaves the same.
    let mut ph1 = match Box::<Privhead, Kmalloc>::new(Privhead::default(), GFP_KERNEL) {
        Ok(b) => b,
        Err(_) => {
            log.crit("ldm_validate_privheads", format_args!("Out of memory."));
            return None;
        }
    };
    let mut ph2 = match Box::<Privhead, Kmalloc>::new(Privhead::default(), GFP_KERNEL) {
        Ok(b) => b,
        Err(_) => {
            log.crit("ldm_validate_privheads", format_args!("Out of memory."));
            return None;
        }
    };
    let mut ph0 = Privhead::default();
    // ldm.c zeroes ph[0]->config_start before the loop, so the primary
    // header is read at absolute sector OFF_PRIV1.  The parse of iteration
    // 0 then fills config_start with the on-disk value, and the backup
    // headers are read relative to it (config_start + OFF_PRIV2/3), because
    // the C loop re-reads ph[0]->config_start every iteration.
    for i in 0..3 {
        let mut sec = [0u8; SECTOR_LEN];
        if !read_into(rd, ph0.config_start.wrapping_add(OFF[i]), &mut sec) {
            log.crit("ldm_validate_privheads", format_args!("Disk read failed."));
            return None;
        }
        let slot = if i == 0 {
            &mut ph0
        } else if i == 1 {
            &mut *ph1
        } else {
            &mut *ph2
        };
        if let Some(parsed) = ldm_parse_privhead(&sec, log) {
            *slot = parsed;
        } else {
            log.error(
                "ldm_validate_privheads",
                format_args!("Cannot find PRIVHEAD {}.", i + 1),
            );
            if i < 2 {
                return None; /* Already logged */
            }
            break; /* FIXME ignore for now, 3rd PH can fail on odd-sized disks */
        }
    }
    if ph0.config_start > capacity || ph0.config_start.wrapping_add(ph0.config_size) > capacity {
        log.crit(
            "ldm_validate_privheads",
            format_args!("Database extends beyond the end of the disk."),
        );
        return None;
    }
    if ph0.logical_disk_start > ph0.config_start
        || ph0.logical_disk_start.wrapping_add(ph0.logical_disk_size) > ph0.config_start
    {
        log.crit(
            "ldm_validate_privheads",
            format_args!("Disk and database overlap."),
        );
        return None;
    }
    if !ldm_compare_privheads(&ph0, &ph1) {
        log.crit(
            "ldm_validate_privheads",
            format_args!("Primary and backup PRIVHEADs don't match."),
        );
        return None;
    }
    // FIXME ignore this for now, like ldm.c: the third privhead is not
    // compared even when it parsed successfully.
    log.debug(
        "ldm_validate_privheads",
        format_args!("Validated PRIVHEADs successfully."),
    );
    Some(ph0)
}

/// ldm_validate_tocblocks(): find and compare the four tables of contents of
/// the LDM Database.  Returns the validated primary tocblock.
fn ldm_validate_tocblocks<R: SectorReader, L: Logger>(
    rd: &mut R,
    base: u64,
    ph: &Privhead,
    log: &LogCtx<'_, L>,
) -> Option<Tocblock> {
    const OFF: [u64; 4] = [OFF_TOCB1, OFF_TOCB2, OFF_TOCB3, OFF_TOCB4];
    // ldm.c stores tb[0] in the ldmdb and kmalloc_objs() one allocation for
    // tb[1..3]; mirror the fallible allocation.
    let mut back = match Box::<[Tocblock; 3], Kmalloc>::new([Tocblock::default(); 3], GFP_KERNEL) {
        Ok(b) => b,
        Err(_) => {
            log.crit("ldm_validate_tocblocks", format_args!("Out of memory."));
            return None;
        }
    };
    let mut nr_tbs = 0;
    let mut toc0: Option<Tocblock> = None;
    // Windows Vista LDM v2.12 does not always have all four TOCBLOCKs so
    // skip any that fail as long as we get at least one valid TOCBLOCK.
    for i in 0..4 {
        let mut sec = [0u8; SECTOR_LEN];
        if !read_into(rd, base.wrapping_add(OFF[i]), &mut sec) {
            log.error(
                "ldm_validate_tocblocks",
                format_args!("Disk read failed for TOCBLOCK {}.", i),
            );
            continue;
        }
        if let Some(t) = ldm_parse_tocblock(&sec, log) {
            if nr_tbs == 0 {
                toc0 = Some(t);
            } else {
                back[nr_tbs - 1] = t;
            }
            nr_tbs += 1;
        }
    }
    if nr_tbs == 0 {
        log.crit(
            "ldm_validate_tocblocks",
            format_args!("Failed to find a valid TOCBLOCK."),
        );
        return None;
    }
    let toc0 = toc0.expect("nr_tbs > 0 means toc0 was stored");
    // Range check the TOCBLOCK against a privhead.
    if toc0.bitmap1_start.wrapping_add(toc0.bitmap1_size) > ph.config_size
        || toc0.bitmap2_start.wrapping_add(toc0.bitmap2_size) > ph.config_size
    {
        log.crit(
            "ldm_validate_tocblocks",
            format_args!("The bitmaps are out of range.  Giving up."),
        );
        return None;
    }
    // Compare all loaded TOCBLOCKs.
    for i in 1..nr_tbs {
        if !ldm_compare_tocblocks(&toc0, &back[i - 1]) {
            log.crit(
                "ldm_validate_tocblocks",
                format_args!("TOCBLOCKs 0 and {} do not match.", i),
            );
            return None;
        }
    }
    log.debug(
        "ldm_validate_tocblocks",
        format_args!("Validated {} TOCBLOCKs successfully.", nr_tbs),
    );
    Some(toc0)
}

/// ldm_validate_vmdb(): read the VMDB and validate it.  Returns the parsed
/// vmdb.
fn ldm_validate_vmdb<R: SectorReader, L: Logger>(
    rd: &mut R,
    base: u64,
    toc: &Tocblock,
    log: &LogCtx<'_, L>,
) -> Option<Vmdb> {
    let mut sec = [0u8; SECTOR_LEN];
    if !read_into(rd, base.wrapping_add(OFF_VMDB), &mut sec) {
        log.crit("ldm_validate_vmdb", format_args!("Disk read failed."));
        return None;
    }
    let vm = ldm_parse_vmdb(&sec, log)?;
    // Are there uncommitted transactions?
    if be16(&sec, 0x10) != Some(0x01) {
        log.crit(
            "ldm_validate_vmdb",
            format_args!("Database is not in a consistent state.  Aborting."),
        );
        return None;
    }
    if vm.vblk_offset != 512 {
        log.info(
            "ldm_validate_vmdb",
            format_args!("VBLKs start at offset 0x{:04x}.", vm.vblk_offset),
        );
    }
    // The last_vblk_seq can be before the end of the vmdb, just make sure it
    // is not out of bounds.
    if (vm.vblk_size.wrapping_mul(vm.last_vblk_seq) as u64) > (toc.bitmap1_size << 9) {
        log.crit(
            "ldm_validate_vmdb",
            format_args!(
                "VMDB exceeds allowed size specified by TOCBLOCK.  Database is corrupt.  Aborting."
            ),
        );
        return None;
    }
    Some(vm)
}

/// ldm_validate_partition_table(): weak test for a dynamic disk: an MS-DOS
/// label with at least one partition of type 0x42.  Any read error returns
/// false to let the next parser try.
fn ldm_validate_partition_table<R: SectorReader, L: Logger>(
    rd: &mut R,
    log: &LogCtx<'_, L>,
) -> bool {
    let mut sec = [0u8; SECTOR_LEN];
    if !read_into(rd, 0, &mut sec) {
        log.info(
            "ldm_validate_partition_table",
            format_args!("Disk read failed."),
        );
        return false;
    }
    if le16(&sec, 0x01FE) != Some(MSDOS_LABEL_MAGIC) {
        return false;
    }
    for i in 0..4 {
        let off = MSDOS_PARTITION_OFF + i * MSDOS_PARTITION_LEN + MSDOS_SYS_IND;
        if sec.get(off) == Some(&LDM_PARTITION) {
            log.debug(
                "ldm_validate_partition_table",
                format_args!("Found W2K dynamic disk partition type."),
            );
            return true;
        }
    }
    false
}

/// ldm_get_disk_objid(): the v_disk entry whose disk_id matches the
/// privhead's disk_id, or None.
fn ldm_get_disk_objid(ldb: &Ldmdb) -> Option<&Vblk> {
    ldb.v_disk.iter().find(
        |v| matches!(&v.data, VblkData::Disk { disk_id } if uuid_equal(disk_id, &ldb.ph.disk_id)),
    )
}

/// ldm_create_data_partitions(): filter the v_part list by the disk's
/// object id and emit the partitions in list order (the list is kept sorted
/// by start sector in ldm_ldmdb_add()).  The "[LDM]" pp_buf marker is
/// replayed by the shim when the parse succeeds, like the C code.
fn ldm_create_data_partitions<L: Logger>(
    ldb: &Ldmdb,
    log: &LogCtx<'_, L>,
    w: &mut Writer<'_>,
) -> bool {
    let disk = match ldm_get_disk_objid(ldb) {
        Some(d) => d,
        None => {
            log.crit(
                "ldm_create_data_partitions",
                format_args!("Can't find the ID of this disk in the database."),
            );
            return false;
        }
    };
    for v in ldb.v_part.iter() {
        let VblkData::Part {
            start,
            size,
            disk_id,
        } = &v.data
        else {
            continue;
        };
        if *disk_id != disk.obj_id {
            continue;
        }
        w.push(Entry {
            from: ldb.ph.logical_disk_start.wrapping_add(*start),
            size: *size,
        });
    }
    true
}

/// ldm_relative(): calculate the next relative offset.  Returns -1 when the
/// offset leaves the buffer, else the range-checked offset.
fn ldm_relative<L: Logger>(
    buf: &[u8],
    buflen: i32,
    base: i32,
    offset: i32,
    log: &LogCtx<'_, L>,
) -> i32 {
    let base = base.wrapping_add(offset);
    if offset < 0 || base > buflen {
        if offset < 0 {
            log.error("ldm_relative", format_args!("offset ({}) < 0", offset));
        }
        if base > buflen {
            log.error(
                "ldm_relative",
                format_args!("base ({}) > buflen ({})", base, buflen),
            );
        }
        return -1;
    }
    let Some(&b) = buf.get(base as usize) else {
        // ldm.c reads through the pointer here; the module docs cover the
        // out-of-range divergence.
        return -1;
    };
    if base.wrapping_add(b as i32) >= buflen {
        log.error(
            "ldm_relative",
            format_args!(
                "base ({}) + buffer[base] ({}) >= buflen ({})",
                base, b, buflen
            ),
        );
        return -1;
    }
    b as i32 + offset + 1
}

/// ldm_get_vnum(): convert a variable-width, big-endian number into CPU
/// order.  No range checking, though at most eight bytes are read; returns
/// 0 on error.
fn ldm_get_vnum<L: Logger>(buf: &[u8], off: usize, log: &LogCtx<'_, L>) -> u64 {
    let Some(&len) = buf.get(off) else {
        return 0;
    };
    let mut tmp: u64 = 0;
    if len != 0 && len <= 8 {
        let Some(bytes) = buf.get(off + 1..off + 1 + len as usize) else {
            return 0;
        };
        for &b in bytes {
            tmp = (tmp << 8) | b as u64;
        }
    } else {
        log.error("ldm_get_vnum", format_args!("Illegal length {}.", len));
    }
    tmp
}

/// ldm_get_vstr(): read a length-prefixed string into a buffer.  Truncates
/// when the length marker exceeds the output buffer, like ldm.c.  Returns
/// the string length excluding the NUL.
fn ldm_get_vstr<L: Logger>(buf: &[u8], off: usize, out: &mut [u8], log: &LogCtx<'_, L>) -> usize {
    let Some(&len) = buf.get(off) else {
        return 0;
    };
    let buflen = out.len();
    let mut len = len as usize;
    if len >= buflen {
        log.error(
            "ldm_get_vstr",
            format_args!("Truncating string {} -> {}.", len, buflen),
        );
        len = buflen - 1;
    }
    if let Some(src) = buf.get(off + 1..off + 1 + len) {
        out[..len].copy_from_slice(src);
    }
    out[len] = 0;
    len
}

/// ldm_parse_cmp3(): read a raw VBLK Component object (version 3).
fn ldm_parse_cmp3<L: Logger>(buf: &[u8], buflen: i32, vb: &mut Vblk, log: &LogCtx<'_, L>) -> bool {
    let r_objid = ldm_relative(buf, buflen, 0x18, 0, log);
    let r_name = ldm_relative(buf, buflen, 0x18, r_objid, log);
    let r_vstate = ldm_relative(buf, buflen, 0x18, r_name, log);
    let r_child = ldm_relative(buf, buflen, 0x1D, r_vstate, log);
    let r_parent = ldm_relative(buf, buflen, 0x2D, r_child, log);
    let (r_stripe, len);
    if vb.flags & VBLK_FLAG_COMP_STRIPE != 0 {
        r_stripe = ldm_relative(buf, buflen, 0x2E, r_parent, log);
        len = ldm_relative(buf, buflen, 0x2E, r_stripe, log);
    } else {
        r_stripe = 0;
        len = r_parent;
    }
    if len < 0 {
        return false;
    }
    let len = len.wrapping_add(VBLK_SIZE_CMP3);
    let Some(declared) = be32(buf, 0x14) else {
        return false;
    };
    if (len as u32) != declared {
        return false;
    }
    // The vblk_comp fields are never read by ldm.c; keep the reads for the
    // ldm_get_vstr()/ldm_get_vnum() diagnostics and discard the values.
    let mut state = [0u8; 16];
    ldm_get_vstr(buf, (0x18 + r_name) as usize, &mut state, log);
    let _ = buf.get((0x18 + r_vstate) as usize).copied();
    let _ = ldm_get_vnum(buf, (0x1D + r_vstate) as usize, log);
    let _ = ldm_get_vnum(buf, (0x2D + r_child) as usize, log);
    if r_stripe != 0 {
        let _ = ldm_get_vnum(buf, (r_parent + 0x2E) as usize, log);
    }
    vb.data = VblkData::Comp;
    true
}

/// ldm_parse_dgr3(): read a raw VBLK Disk Group object (version 3).
fn ldm_parse_dgr3<L: Logger>(buf: &[u8], buflen: i32, vb: &mut Vblk, log: &LogCtx<'_, L>) -> bool {
    let r_objid = ldm_relative(buf, buflen, 0x18, 0, log);
    let r_name = ldm_relative(buf, buflen, 0x18, r_objid, log);
    let r_diskid = ldm_relative(buf, buflen, 0x18, r_name, log);
    let len;
    if vb.flags & VBLK_FLAG_DGR3_IDS != 0 {
        let r_id1 = ldm_relative(buf, buflen, 0x24, r_diskid, log);
        len = ldm_relative(buf, buflen, 0x24, r_id1, log);
    } else {
        len = r_diskid;
    }
    if len < 0 {
        return false;
    }
    let len = len.wrapping_add(VBLK_SIZE_DGR3);
    let Some(declared) = be32(buf, 0x14) else {
        return false;
    };
    if (len as u32) != declared {
        return false;
    }
    // vblk_dgrp.disk_id is never read by ldm.c; keep the read for the
    // truncation diagnostic and discard it.
    let mut disk_id = [0u8; 64];
    ldm_get_vstr(buf, (0x18 + r_name) as usize, &mut disk_id, log);
    vb.data = VblkData::Dgrp;
    true
}

/// ldm_parse_dgr4(): read a raw VBLK Disk Group object (version 4).  The
/// parsed object id goes into a scratch buffer ldm.c never reads again.
fn ldm_parse_dgr4<L: Logger>(buf: &[u8], buflen: i32, vb: &mut Vblk, log: &LogCtx<'_, L>) -> bool {
    let mut scratch = [0u8; 64];
    let r_objid = ldm_relative(buf, buflen, 0x18, 0, log);
    let r_name = ldm_relative(buf, buflen, 0x18, r_objid, log);
    let len;
    if vb.flags & VBLK_FLAG_DGR4_IDS != 0 {
        let r_id1 = ldm_relative(buf, buflen, 0x44, r_name, log);
        len = ldm_relative(buf, buflen, 0x44, r_id1, log);
    } else {
        len = r_name;
    }
    if len < 0 {
        return false;
    }
    let len = len.wrapping_add(VBLK_SIZE_DGR4);
    let Some(declared) = be32(buf, 0x14) else {
        return false;
    };
    if (len as u32) != declared {
        return false;
    }
    ldm_get_vstr(buf, (0x18 + r_objid) as usize, &mut scratch, log);
    vb.data = VblkData::Dgrp;
    true
}

/// ldm_parse_dsk3(): read a raw VBLK Disk object (version 3).  The disk
/// GUID sits at 0x19+r_name as a 36-character ASCII string.
fn ldm_parse_dsk3<L: Logger>(buf: &[u8], buflen: i32, vb: &mut Vblk, log: &LogCtx<'_, L>) -> bool {
    let r_objid = ldm_relative(buf, buflen, 0x18, 0, log);
    let r_name = ldm_relative(buf, buflen, 0x18, r_objid, log);
    let r_diskid = ldm_relative(buf, buflen, 0x18, r_name, log);
    let len = ldm_relative(buf, buflen, 0x18, r_diskid, log);
    if len < 0 {
        return false;
    }
    let len = len.wrapping_add(VBLK_SIZE_DSK3);
    let Some(declared) = be32(buf, 0x14) else {
        return false;
    };
    if (len as u32) != declared {
        return false;
    }
    // alt_name is never read by ldm.c; keep the read for the truncation
    // diagnostic and discard it.
    let mut alt_name = [0u8; 128];
    ldm_get_vstr(buf, (0x18 + r_diskid) as usize, &mut alt_name, log);
    let Some(guid_str) = buf.get((0x19 + r_name) as usize..) else {
        return false;
    };
    let Some(disk_id) = uuid_parse_str(guid_str) else {
        return false;
    };
    vb.data = VblkData::Disk { disk_id };
    true
}

/// ldm_parse_dsk4(): read a raw VBLK Disk object (version 4).  The disk
/// GUID sits at 0x18+r_name as 16 raw bytes (import_uuid()).
fn ldm_parse_dsk4<L: Logger>(buf: &[u8], buflen: i32, vb: &mut Vblk, log: &LogCtx<'_, L>) -> bool {
    let r_objid = ldm_relative(buf, buflen, 0x18, 0, log);
    let r_name = ldm_relative(buf, buflen, 0x18, r_objid, log);
    let len = r_name;
    if len < 0 {
        return false;
    }
    let len = len.wrapping_add(VBLK_SIZE_DSK4);
    let Some(declared) = be32(buf, 0x14) else {
        return false;
    };
    if (len as u32) != declared {
        return false;
    }
    let Some(disk_id) = import_uuid(buf, (0x18 + r_name) as usize) else {
        return false;
    };
    vb.data = VblkData::Disk { disk_id };
    true
}

/// ldm_parse_prt3(): read a raw VBLK Partition object (version 3).
fn ldm_parse_prt3<L: Logger>(buf: &[u8], buflen: i32, vb: &mut Vblk, log: &LogCtx<'_, L>) -> bool {
    let r_objid = ldm_relative(buf, buflen, 0x18, 0, log);
    if r_objid < 0 {
        log.error("ldm_parse_prt3", format_args!("r_objid {} < 0", r_objid));
        return false;
    }
    let r_name = ldm_relative(buf, buflen, 0x18, r_objid, log);
    if r_name < 0 {
        log.error("ldm_parse_prt3", format_args!("r_name {} < 0", r_name));
        return false;
    }
    let r_size = ldm_relative(buf, buflen, 0x34, r_name, log);
    if r_size < 0 {
        log.error("ldm_parse_prt3", format_args!("r_size {} < 0", r_size));
        return false;
    }
    let r_parent = ldm_relative(buf, buflen, 0x34, r_size, log);
    if r_parent < 0 {
        log.error("ldm_parse_prt3", format_args!("r_parent {} < 0", r_parent));
        return false;
    }
    let r_diskid = ldm_relative(buf, buflen, 0x34, r_parent, log);
    if r_diskid < 0 {
        log.error("ldm_parse_prt3", format_args!("r_diskid {} < 0", r_diskid));
        return false;
    }
    let len;
    if vb.flags & VBLK_FLAG_PART_INDEX != 0 {
        len = ldm_relative(buf, buflen, 0x34, r_diskid, log);
        if len < 0 {
            log.error("ldm_parse_prt3", format_args!("r_index {} < 0", len));
            return false;
        }
    } else {
        len = r_diskid;
    }
    if len < 0 {
        log.error("ldm_parse_prt3", format_args!("len {} < 0", len));
        return false;
    }
    let len = len.wrapping_add(VBLK_SIZE_PRT3);
    let Some(declared) = be32(buf, 0x14) else {
        return false;
    };
    if (len as u32) > declared {
        log.error(
            "ldm_parse_prt3",
            format_args!("len {} > BE32(buffer + 0x14) {}", len, declared),
        );
        return false;
    }
    let Some(start) = be64(buf, (0x24 + r_name) as usize) else {
        return false;
    };
    // volume_offset, parent_id and partnum are never read by ldm.c; keep
    // the reads for the diagnostics and discard the values.
    let _ = be64(buf, (0x2C + r_name) as usize);
    let size = ldm_get_vnum(buf, (0x34 + r_name) as usize, log);
    let _ = ldm_get_vnum(buf, (0x34 + r_size) as usize, log);
    let disk_id = ldm_get_vnum(buf, (0x34 + r_parent) as usize, log);
    if vb.flags & VBLK_FLAG_PART_INDEX != 0 {
        let _ = buf.get((0x35 + r_diskid) as usize).copied();
    }
    vb.data = VblkData::Part {
        start,
        size,
        disk_id,
    };
    true
}

/// ldm_parse_vol5(): read a raw VBLK Volume object (version 5).
fn ldm_parse_vol5<L: Logger>(buf: &[u8], buflen: i32, vb: &mut Vblk, log: &LogCtx<'_, L>) -> bool {
    let r_objid = ldm_relative(buf, buflen, 0x18, 0, log);
    if r_objid < 0 {
        log.error("ldm_parse_vol5", format_args!("r_objid {} < 0", r_objid));
        return false;
    }
    let r_name = ldm_relative(buf, buflen, 0x18, r_objid, log);
    if r_name < 0 {
        log.error("ldm_parse_vol5", format_args!("r_name {} < 0", r_name));
        return false;
    }
    let r_vtype = ldm_relative(buf, buflen, 0x18, r_name, log);
    if r_vtype < 0 {
        log.error("ldm_parse_vol5", format_args!("r_vtype {} < 0", r_vtype));
        return false;
    }
    let r_disable_drive_letter = ldm_relative(buf, buflen, 0x18, r_vtype, log);
    if r_disable_drive_letter < 0 {
        log.error(
            "ldm_parse_vol5",
            format_args!("r_disable_drive_letter {} < 0", r_disable_drive_letter),
        );
        return false;
    }
    let r_child = ldm_relative(buf, buflen, 0x2D, r_disable_drive_letter, log);
    if r_child < 0 {
        log.error("ldm_parse_vol5", format_args!("r_child {} < 0", r_child));
        return false;
    }
    let r_size = ldm_relative(buf, buflen, 0x3D, r_child, log);
    if r_size < 0 {
        log.error("ldm_parse_vol5", format_args!("r_size {} < 0", r_size));
        return false;
    }
    let r_id1 = if vb.flags & VBLK_FLAG_VOLU_ID1 != 0 {
        let r = ldm_relative(buf, buflen, 0x52, r_size, log);
        if r < 0 {
            log.error("ldm_parse_vol5", format_args!("r_id1 {} < 0", r));
            return false;
        }
        r
    } else {
        r_size
    };
    let r_id2 = if vb.flags & VBLK_FLAG_VOLU_ID2 != 0 {
        let r = ldm_relative(buf, buflen, 0x52, r_id1, log);
        if r < 0 {
            log.error("ldm_parse_vol5", format_args!("r_id2 {} < 0", r));
            return false;
        }
        r
    } else {
        r_id1
    };
    let r_size2 = if vb.flags & VBLK_FLAG_VOLU_SIZE != 0 {
        let r = ldm_relative(buf, buflen, 0x52, r_id2, log);
        if r < 0 {
            log.error("ldm_parse_vol5", format_args!("r_size2 {} < 0", r));
            return false;
        }
        r
    } else {
        r_id2
    };
    let len = if vb.flags & VBLK_FLAG_VOLU_DRIVE != 0 {
        let r = ldm_relative(buf, buflen, 0x52, r_size2, log);
        if r < 0 {
            log.error("ldm_parse_vol5", format_args!("r_drive {} < 0", r));
            return false;
        }
        r
    } else {
        r_size2
    };
    if len < 0 {
        log.error("ldm_parse_vol5", format_args!("len {} < 0", len));
        return false;
    }
    let len = len.wrapping_add(VBLK_SIZE_VOL5);
    let Some(declared) = be32(buf, 0x14) else {
        return false;
    };
    if (len as u32) > declared {
        log.error(
            "ldm_parse_vol5",
            format_args!("len {} > BE32(buffer + 0x14) {}", len, declared),
        );
        return false;
    }
    // The vblk_volu fields are never read by ldm.c; keep the reads for the
    // diagnostics and discard the values.
    let mut volume_type = [0u8; 16];
    ldm_get_vstr(buf, (0x18 + r_name) as usize, &mut volume_type, log);
    let _ = buf
        .get((0x18 + r_disable_drive_letter) as usize..)
        .and_then(|s| s.get(..16));
    let _ = ldm_get_vnum(buf, (0x3D + r_child) as usize, log);
    let _ = buf.get((0x41 + r_size) as usize).copied();
    let _ = buf
        .get((0x42 + r_size) as usize..)
        .and_then(|s| s.get(..16));
    if vb.flags & VBLK_FLAG_VOLU_DRIVE != 0 {
        let mut drive_hint = [0u8; 4];
        ldm_get_vstr(buf, (0x52 + r_size) as usize, &mut drive_hint, log);
    }
    vb.data = VblkData::Volu;
    true
}

/// ldm_parse_vblk(): read the fields common to all VBLK types, then
/// delegate the rest to the type-specific helpers.
fn ldm_parse_vblk<L: Logger>(buf: &[u8], len: i32, vb: &mut Vblk, log: &LogCtx<'_, L>) -> bool {
    let r_objid = ldm_relative(buf, len, 0x18, 0, log);
    if r_objid < 0 {
        log.error("ldm_parse_vblk", format_args!("VBLK header is corrupt."));
        return false;
    }
    let (Some(&flags), Some(&ty)) = (buf.get(0x12), buf.get(0x13)) else {
        return false;
    };
    vb.flags = flags;
    vb.ty = ty;
    vb.obj_id = ldm_get_vnum(buf, 0x18, log);
    // vb->name is never read by ldm.c; keep the read for the truncation
    // diagnostic and discard it.
    let mut name = [0u8; 64];
    ldm_get_vstr(buf, (0x18 + r_objid) as usize, &mut name, log);
    let result = match vb.ty {
        VBLK_CMP3 => ldm_parse_cmp3(buf, len, vb, log),
        VBLK_DSK3 => ldm_parse_dsk3(buf, len, vb, log),
        VBLK_DSK4 => ldm_parse_dsk4(buf, len, vb, log),
        VBLK_DGR3 => ldm_parse_dgr3(buf, len, vb, log),
        VBLK_DGR4 => ldm_parse_dgr4(buf, len, vb, log),
        VBLK_PRT3 => ldm_parse_prt3(buf, len, vb, log),
        VBLK_VOL5 => ldm_parse_vol5(buf, len, vb, log),
        _ => false,
    };
    if result {
        log.debug(
            "ldm_parse_vblk",
            format_args!("Parsed VBLK 0x{:x} (type: 0x{:02x}) ok.", vb.obj_id, vb.ty),
        );
    } else {
        log.error(
            "ldm_parse_vblk",
            format_args!(
                "Failed to parse VBLK 0x{:x} (type: 0x{:02x}).",
                vb.obj_id, vb.ty
            ),
        );
    }
    result
}

/// ldm_ldmdb_add(): parse one raw VBLK and insert it into the matching list.
/// Partitions are sorted by start sector within each disk, exactly like the
/// C list walk.
fn ldm_ldmdb_add<L: Logger>(data: &[u8], len: i32, ldb: &mut Ldmdb, log: &LogCtx<'_, L>) -> bool {
    let mut vb = Vblk::default();
    if !ldm_parse_vblk(data, len, &mut vb, log) {
        return false;
    }
    match vb.ty {
        VBLK_DGR3 | VBLK_DGR4 => ldmdb_push(&mut ldb.v_dgrp, vb, log),
        VBLK_DSK3 | VBLK_DSK4 => ldmdb_push(&mut ldb.v_disk, vb, log),
        VBLK_VOL5 => ldmdb_push(&mut ldb.v_volu, vb, log),
        VBLK_CMP3 => ldmdb_push(&mut ldb.v_comp, vb, log),
        VBLK_PRT3 => {
            let VblkData::Part { disk_id, start, .. } = &vb.data else {
                // Unreachable: the type dispatch above produces Part for
                // VBLK_PRT3.
                return true;
            };
            let new_disk = *disk_id;
            let new_start = *start;
            // Sort by the partition's start sector; the C list walk inserts
            // before the first same-disk entry with a larger start.
            let pos = ldb
                .v_part
                .iter()
                .position(|v| {
                    matches!(&v.data,
                        VblkData::Part { disk_id, start, .. }
                            if *disk_id == new_disk && *start > new_start)
                })
                .unwrap_or(ldb.v_part.len());
            if ldb.v_part.push(vb, GFP_KERNEL).is_err() {
                log.crit("ldm_ldmdb_add", format_args!("Out of memory."));
                return false;
            }
            let mut i = ldb.v_part.len() - 1;
            while i > pos {
                ldb.v_part.as_mut_slice().swap(i, i - 1);
                i -= 1;
            }
            true
        }
        // Unknown types are parsed but stored nowhere, like ldm.c.
        _ => true,
    }
}

/// The OOM exit shared by the list insertions of ldm_ldmdb_add().
fn ldmdb_push<L: Logger>(list: &mut Vec<Vblk, Kmalloc>, vb: Vblk, log: &LogCtx<'_, L>) -> bool {
    if list.push(vb, GFP_KERNEL).is_err() {
        log.crit("ldm_ldmdb_add", format_args!("Out of memory."));
        return false;
    }
    true
}

/// ldm_frag_add(): add a VBLK fragment to the list; fragmented VBLKs may
/// not be consecutive in the database, so they are pieced together later.
fn ldm_frag_add<L: Logger>(
    data: &[u8],
    size: i32,
    frags: &mut Vec<Frag, Kmalloc>,
    log: &LogCtx<'_, L>,
) -> bool {
    if size < 2 * VBLK_SIZE_HEAD {
        log.error("ldm_frag_add", format_args!("Value of size is too small."));
        return false;
    }
    let Some(group) = be32(data, 0x08) else {
        return false;
    };
    let Some(rec) = be16(data, 0x0C) else {
        return false;
    };
    let Some(num) = be16(data, 0x0E) else {
        return false;
    };
    if num < 1 || num > 4 {
        log.error(
            "ldm_frag_add",
            format_args!("A VBLK claims to have {} parts.", num),
        );
        return false;
    }
    if rec >= num {
        log.error(
            "ldm_frag_add",
            format_args!("REC value ({}) exceeds NUM value ({})", rec, num),
        );
        return false;
    }
    let idx = match frags.iter().position(|f| f.group == group) {
        Some(i) => i,
        None => {
            // kmalloc(sizeof(*f) + size*num) in ldm.c; f->data[] holds
            // VBLK_SIZE_HEAD + (size - VBLK_SIZE_HEAD) * num bytes, so the
            // full size*num bytes are never exceeded.
            let total = (size as usize).wrapping_mul(num as usize);
            let fdata = match Vec::from_elem(0u8, total, GFP_KERNEL) {
                Ok(v) => v,
                Err(_) => {
                    log.crit("ldm_frag_add", format_args!("Out of memory."));
                    return false;
                }
            };
            let f = Frag {
                group,
                num: num as u8,
                map: (0xFFu8 << num) as u8,
                data: fdata,
            };
            if frags.push(f, GFP_KERNEL).is_err() {
                log.crit("ldm_frag_add", format_args!("Out of memory."));
                return false;
            }
            frags.len() - 1
        }
    };
    let f = &mut frags[idx];
    if rec >= f.num as u16 {
        log.error(
            "ldm_frag_add",
            format_args!("REC value ({}) exceeds NUM value ({})", rec, f.num),
        );
        return false;
    }
    if f.map & (1u8 << rec) != 0 {
        log.error(
            "ldm_frag_add",
            format_args!("Duplicate VBLK, part {}.", rec),
        );
        f.map &= 0x7F; /* Mark the group as broken */
        return false;
    }
    f.map |= 1u8 << rec;
    if rec == 0 {
        let Some(head) = data.get(..VBLK_SIZE_HEAD as usize) else {
            return false;
        };
        f.data[..VBLK_SIZE_HEAD as usize].copy_from_slice(head);
    }
    let Some(body) = data.get(VBLK_SIZE_HEAD as usize..size as usize) else {
        return false;
    };
    let dst =
        VBLK_SIZE_HEAD as usize + (rec as usize).wrapping_mul((size - VBLK_SIZE_HEAD) as usize);
    let Some(slot) = f.data.get_mut(dst..dst + body.len()) else {
        return false;
    };
    slot.copy_from_slice(body);
    true
}

/// ldm_frag_commit(): validate fragmented VBLKs and add them to the
/// database.  f->map must be complete (0xFF), mirroring ldm.c.
fn ldm_frag_commit<L: Logger>(frags: &[Frag], ldb: &mut Ldmdb, log: &LogCtx<'_, L>) -> bool {
    for f in frags {
        if f.map != 0xFF {
            log.error(
                "ldm_frag_commit",
                format_args!("VBLK group {} is incomplete (0x{:02x}).", f.group, f.map),
            );
            return false;
        }
        let len = (f.num as u32).wrapping_mul(ldb.vm.vblk_size) as i32;
        if !ldm_ldmdb_add(f.data.as_slice(), len, ldb, log) {
            return false; /* Already logged */
        }
    }
    true
}

/// ldm_get_vblks(): read the on-disk database of VBLKs into memory.
fn ldm_get_vblks<R: SectorReader, L: Logger>(
    rd: &mut R,
    base: u64,
    ldb: &mut Ldmdb,
    log: &LogCtx<'_, L>,
) -> bool {
    // ldm.c reads vblk_size into an int and divides in int arithmetic, so
    // the values are wrapped the same way here.
    let size = ldb.vm.vblk_size as i32;
    let perbuf = 512 / size;
    let skip = (ldb.vm.vblk_offset >> 9) as i32;
    let finish = ((size as u32).wrapping_mul(ldb.vm.last_vblk_seq) >> 9) as i32;
    let mut frags: Vec<Frag, Kmalloc> = Vec::new();
    // The early exits mirror ldm.c's goto out: ldm_frag_commit() only runs
    // after the sector walk completes.
    'outer: {
        for s in skip..finish {
            let mut sec = [0u8; SECTOR_LEN];
            if !read_into(
                rd,
                base.wrapping_add(OFF_VMDB).wrapping_add(s as u64),
                &mut sec,
            ) {
                log.crit("ldm_get_vblks", format_args!("Disk read failed."));
                break 'outer false;
            }
            for v in 0..perbuf {
                let off = (v * size) as usize;
                // Pass the rest of the sector, like the C pointer walk: reads
                // within the sector see the same bytes ldm.c sees.
                let data = &sec[off..];
                if be32(data, 0) != Some(MAGIC_VBLK) {
                    log.error("ldm_get_vblks", format_args!("Expected to find a VBLK."));
                    break 'outer false;
                }
                let recs = match be16(data, 0x0E) {
                    Some(r) => r,
                    None => break 'outer false,
                };
                if recs == 1 {
                    if !ldm_ldmdb_add(data, size, ldb, log) {
                        break 'outer false; /* Already logged */
                    }
                } else if recs > 1 {
                    if !ldm_frag_add(data, size, &mut frags, log) {
                        break 'outer false; /* Already logged */
                    }
                }
                /* else Record is not in use, ignore it. */
            }
        }
        ldm_frag_commit(frags.as_slice(), ldb, log) /* Failures, already logged */
    }
}

/// Parses an LDM dynamic disk, mirroring ldm_partition()'s return values:
/// 1 when the disk was claimed and the data partitions were created, 0 when
/// the disk is not a dynamic disk, and -1 on any error before or while the
/// database was read.
///
/// 'capacity' is get_capacity(state->disk) in sectors; the privhead and
/// database offsets are range-checked against it like ldm.c.
pub fn parse<R: SectorReader, L: Logger>(
    rd: &mut R,
    capacity: u64,
    debug: bool,
    log: &L,
    w: &mut Writer<'_>,
) -> i32 {
    let log = LogCtx::new(log, debug);
    let mut result = -1;

    // Look for signs of a Dynamic Disk.
    if !ldm_validate_partition_table(rd, &log) {
        return 0;
    }
    let mut ldb = match Box::<Ldmdb, Kmalloc>::new(Ldmdb::default(), GFP_KERNEL) {
        Ok(b) => b,
        Err(_) => {
            log.crit("ldm_partition", format_args!("Out of memory."));
            return -1;
        }
    };
    // Parse and check privheads.
    match ldm_validate_privheads(rd, capacity, &log) {
        Some(ph) => ldb.ph = ph,
        None => return -1, /* Already logged */
    }
    // All further references are relative to base (database start).
    let base = ldb.ph.config_start;
    // Parse and check tocs and vmdb.
    match ldm_validate_tocblocks(rd, base, &ldb.ph, &log) {
        Some(toc) => ldb.toc = toc,
        None => return -1, /* Already logged */
    }
    match ldm_validate_vmdb(rd, base, &ldb.toc, &log) {
        Some(vm) => ldb.vm = vm,
        None => return -1, /* Already logged */
    }
    if !ldm_get_vblks(rd, base, &mut ldb, &log) {
        log.crit(
            "ldm_partition",
            format_args!("Failed to read the VBLKs from the database."),
        );
        return -1;
    }
    // Finally, create the data partition devices.
    if ldm_create_data_partitions(&ldb, &log, w) {
        log.debug(
            "ldm_partition",
            format_args!("Parsed LDM database successfully."),
        );
        result = 1;
    }
    /* else Already logged */
    result
}

// --- FFI glue -------------------------------------------------------------
//
// The kernel keeps its own state type (parsed_partitions) and sector cache,
// so both are reached through callbacks, exactly like the other partition
// parsers.  Keeping this boundary small is what lets the parser above be
// tested byte-for-byte from userspace.

/// Reads one 512-byte sector into 'out'; returns false on I/O error.
pub type ReadSectorFn = unsafe extern "C" fn(ctx: *mut c_void, sector: u64, out: *mut u8) -> bool;

/// Emits one diagnostic line; func is NUL-terminated, msg is NUL-terminated
/// and level is one of the LogLevel discriminants (0..3).
pub type LogFn =
    unsafe extern "C" fn(ctx: *mut c_void, level: c_int, func: *const c_char, msg: *const c_char);

struct CReader {
    ctx: *mut c_void,
    read: ReadSectorFn,
    buf: [u8; SECTOR_LEN],
}

impl SectorReader for CReader {
    fn read(&mut self, sector: u64) -> Option<&[u8]> {
        // SAFETY: ctx and read stay valid for the duration of the call and
        // buf is SECTOR_LEN writable bytes, per the rust_ldm_parse contract.
        let ok = unsafe { (self.read)(self.ctx, sector, self.buf.as_mut_ptr()) };
        if ok {
            Some(&self.buf[..])
        } else {
            None
        }
    }
}

struct CLog {
    ctx: *mut c_void,
    log: LogFn,
}

impl Logger for CLog {
    fn log(&self, level: LogLevel, func: &str, msg: &[u8]) {
        // func may be any &str; copy it into a NUL-terminated scratch
        // buffer.  msg comes from FmtBuf and is already NUL-terminated.
        let mut fbuf = [0u8; 64];
        let n = core::cmp::min(func.len(), fbuf.len() - 1);
        fbuf[..n].copy_from_slice(&func.as_bytes()[..n]);
        // SAFETY: ctx and log stay valid for the duration of the call and
        // fbuf/msg are NUL-terminated byte strings, per the rust_ldm_parse
        // contract.
        unsafe {
            (self.log)(
                self.ctx,
                level as c_int,
                fbuf.as_ptr() as *const c_char,
                msg.as_ptr() as *const c_char,
            );
        }
    }
}

/// Entry point called from the C shim.
///
/// # Safety
///
/// ctx/read/log must stay valid for the duration of the call, out must
/// point to cap writable Entry slots, and out_len must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_ldm_parse(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    log: Option<LogFn>,
    capacity: u64,
    debug: bool,
    out: *mut Entry,
    cap: c_int,
    out_len: *mut usize,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
    let log = match log {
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
    let clog = CLog { ctx, log };
    // SAFETY: the caller guarantees out points to cap writable entries and
    // out_len is a valid pointer, per the function contract.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
    let mut w = Writer::new(out_slice);
    let ret = parse(&mut rd, capacity, debug, &clog, &mut w);
    // SAFETY: out_len is a valid pointer, per the function contract.
    unsafe { *out_len = w.len() };
    // w.is_full() is intentionally not an error: put_partition() silently
    // drops entries beyond state->limit in ldm.c, and the shim replayed
    // only the stored entries, so the result already matches.
    ret
}
