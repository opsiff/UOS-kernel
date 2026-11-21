// SPDX-License-Identifier: GPL-2.0
//! Macintosh partition map (Apple partition scheme) parser.
//!
//! The rules mirror block/partitions/mac.c one for one; comments here only
//! record why a rule exists or where behaviour is subtle. Field offsets come
//! from struct mac_partition and struct mac_driver_desc in mac.h; the
//! constants below sit next to the layout they describe instead of being
//! copied around.

use core::ffi::c_void;

/// Bytes of one logical sector used by the Mac format. mac.c reads whole
/// sectors through read_part_sector() and indexes one partition map entry
/// per block, so the parser deals in 512-byte units.
pub const SECTOR_LEN: usize = 512;

/// MAC_DRIVER_MAGIC from mac.h: signature of the driver descriptor block.
const DRIVER_MAGIC: u16 = 0x4552;
/// MAC_PARTITION_MAGIC from mac.h: signature of a partition map entry.
const PARTITION_MAGIC: u16 = 0x504d;
/// DISK_MAX_PARTS from include/linux/genhd.h.
const DISK_MAX_PARTS: u32 = 256;

// struct mac_driver_desc (mac.h): signature at offset 0, block_size at 2.
const MD_SIGNATURE: usize = 0;
const MD_BLOCK_SIZE: usize = 2;

// struct mac_partition (mac.h) field offsets. The struct is not packed but
// every member is naturally aligned, so it is 136 bytes with no padding.
const PART_SIGNATURE: usize = 0;
const PART_MAP_COUNT: usize = 4;
const PART_START_BLOCK: usize = 8;
const PART_BLOCK_COUNT: usize = 12;
const PART_TYPE: usize = 48;
// The remaining field offsets and the bootable bit are only touched by the
// CONFIG_PPC_PMAC root guessing below, so gate them with it.
#[cfg(CONFIG_PPC_PMAC)]
const PART_NAME: usize = 16;
#[cfg(CONFIG_PPC_PMAC)]
const PART_STATUS: usize = 88;
#[cfg(CONFIG_PPC_PMAC)]
const PART_PROCESSOR: usize = 120;
#[cfg(CONFIG_PPC_PMAC)]
/// MAC_STATUS_BOOTABLE from mac.h: status bit marking a bootable entry.
const STATUS_BOOTABLE: u32 = 8;
/// sizeof(struct mac_partition) from mac.h.
pub const PART_SIZE: usize = 136;

/// ADDPART_FLAG_RAID from block/blk.h.
pub const ADDPART_FLAG_RAID: i32 = 1;

// mac.c calls both symbols only inside its CONFIG_PPC_PMAC block. The
// declarations stay unconditional and only the calls are gated on
// cfg(CONFIG_PPC_PMAC), so x86 builds never reference the symbols while
// powermac builds resolve them against the kernel image and this shim.
// The foreign items are pub so that dead-code analysis treats the cfg-gated
// declarations as part of the public surface instead of unused leftovers on
// x86 builds, where nothing calls them.
unsafe extern "C" {
    /// arch/powerpc/platforms/powermac/setup.c: remembers the best bootable
    /// partition as the candidate root device.
    pub fn note_bootable_part(dev: u32, part: i32, goodness: i32);
    /// mac_rust_shim.c: the Rust side cannot expand machine_is(powermac), so
    /// the check lives in C next to the platform header.
    pub fn mac_partition_rust_is_powermac() -> bool;
}

/// One partition as the caller wants it. The number is the 1-based slot
/// index (1..blocks_in_map), mirroring the `slot` counter in mac.c; the
/// caller stores entries at exactly that index.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// 1-based slot index, as mac.c numbers its partitions.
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

/// is_power_of_2() from include/linux/log2.h, on the u32 the field holds.
fn is_power_of_2(x: u32) -> bool {
    x != 0 && (x & (x - 1)) == 0
}

/// round_down() from include/linux/kernel.h, for the power-of-two 512 only.
fn round_down_512(x: u32) -> u32 {
    x & !(512 - 1)
}

/// The ASCII case folding the kernel's tolower() performs; bytes outside
/// A-Z are returned unchanged, so a field byte can never equal a literal
/// letter unless it really is that letter.
fn ascii_lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() {
        b + 32
    } else {
        b
    }
}

/// strncasecmp(t, "Linux_RAID", 10) == 0 from mac.c: the first ten type
/// bytes match case-insensitively. A NUL among them stops the C comparison
/// short with a non-zero result, which the per-byte compare also rejects.
fn type_is_linux_raid(t: &[u8]) -> bool {
    const LIT: &[u8] = b"Linux_RAID";

    t.len() >= LIT.len()
        && t[..LIT.len()]
            .iter()
            .zip(LIT)
            .all(|(&a, &b)| ascii_lower(a) == ascii_lower(b))
}

// Everything below is the powermac-only half of mac.c (the root-device
// guessing). It is gated the same way mac.c gates it, so x86 builds of both
// parsers are byte-for-byte equivalent in behaviour: the block compiles out.

/// strnlen() over a fixed-size buffer.
#[cfg(CONFIG_PPC_PMAC)]
fn strnlen(s: &[u8], n: usize) -> usize {
    let mut i = 0;
    while i < n && s[i] != 0 {
        i += 1;
    }
    i
}

/// mac_fix_string() from mac.c: turns trailing spaces into NULs in place.
#[cfg(CONFIG_PPC_PMAC)]
fn trim_trailing_spaces(s: &mut [u8]) {
    for b in s.iter_mut().rev() {
        if *b == b' ' {
            *b = 0;
        } else {
            break;
        }
    }
}

/// strcasecmp(a, lit) == 0 for a fixed literal: the lit.len() bytes match
/// case-insensitively and a[lit.len()] is NUL (the literal's terminator).
#[cfg(CONFIG_PPC_PMAC)]
fn eq_str_ci(a: &[u8], lit: &[u8]) -> bool {
    if a.len() <= lit.len() {
        return false;
    }
    for i in 0..lit.len() {
        if ascii_lower(a[i]) != ascii_lower(lit[i]) {
            return false;
        }
    }
    a[lit.len()] == 0
}

/// strncasecmp(a, lit, lit.len()) == 0: the first lit.len() bytes match
/// case-insensitively and none of them is NUL (a NUL stops the C comparison
/// short with a non-zero result).
#[cfg(CONFIG_PPC_PMAC)]
fn eq_strn_ci(a: &[u8], lit: &[u8]) -> bool {
    if a.len() < lit.len() {
        return false;
    }
    for i in 0..lit.len() {
        if ascii_lower(a[i]) != ascii_lower(lit[i]) || a[i] == 0 {
            return false;
        }
    }
    true
}

/// The root-device guessing block of mac.c, kept exactly in its C order.
/// strncmp(part->name, "/", sizeof(part->name)) == 0 is the kernel strncmp,
/// which stops at the first NUL, so it means name[0] == '/' and name[1] == 0.
#[cfg(CONFIG_PPC_PMAC)]
fn mac_ppc_goodness(slot: i32, part: &[u8], found_root: &mut i32, found_root_goodness: &mut i32) {
    // mac.c runs mac_fix_string() on the on-disk bytes before comparing;
    // work on copies so the cached sector is not mutated.
    let mut processor = [0u8; 16];
    let mut name = [0u8; 32];
    let mut ptype = [0u8; 32];
    processor.copy_from_slice(&part[PART_PROCESSOR..PART_PROCESSOR + 16]);
    name.copy_from_slice(&part[PART_NAME..PART_NAME + 32]);
    ptype.copy_from_slice(&part[PART_TYPE..PART_TYPE + 32]);
    trim_trailing_spaces(&mut processor);
    trim_trailing_spaces(&mut name);
    trim_trailing_spaces(&mut ptype);

    let mut goodness: i32 = 0;

    if (be32(part, PART_STATUS) & STATUS_BOOTABLE) != 0 && eq_str_ci(&processor, b"powerpc") {
        goodness += 1;
    }

    if eq_str_ci(&ptype, b"Apple_UNIX_SVR2")
        || (eq_strn_ci(&ptype, b"Linux") && !eq_str_ci(&ptype, b"Linux_swap"))
    {
        goodness += 1;
        let l = strnlen(&name, name.len());
        if name[0] == b'/' && name[1] == 0 {
            goodness += 1;
        }
        for i in 0..=(l as i32 - 4) {
            if eq_strn_ci(&name[i as usize..], b"root") {
                goodness += 2;
                break;
            }
        }
        if eq_strn_ci(&name, b"swap") {
            goodness -= 1;
        }
    }

    if goodness > *found_root_goodness {
        *found_root = slot;
        *found_root_goodness = goodness;
    }
}

/// Parses a Macintosh partition map.
///
/// Returns 1 when the disk carries a Mac partition map we own, 0 when it
/// does not (the caller tries the next parser), -1 when a sector could not
/// be read before the map was claimed, and -4 when a read failed inside the
/// partition loop, mirroring mac_partition()'s return values. `_dev` is
/// the dev_t of the whole disk, used only by the cfg(CONFIG_PPC_PMAC) root
/// guessing; x86 callers pass anything.
///
/// The -4 code exists because mac.c has already written the " [mac]" marker
/// and the entries it parsed before the failing read; the shim replays that
/// partial state and returns -1, so dmesg and state->parts stay identical.
pub fn parse<R: SectorReader>(rd: &mut R, limit: i32, _dev: u32, w: &mut Writer<'_>) -> i32 {
    // Block 0 is the driver descriptor. Copy it so the borrow of the reader
    // ends before the writer is touched.
    let mut sec0 = [0u8; SECTOR_LEN];
    match rd.read(0) {
        Some(d) => sec0.copy_from_slice(d),
        None => return -1,
    }
    let data: &[u8] = &sec0;

    if be16(data, MD_SIGNATURE) != DRIVER_MAGIC {
        return 0;
    }
    let secsize: u32 = be16(data, MD_BLOCK_SIZE) as u32;

    // mac.c requires a power-of-two block size; anything else can put a
    // partition entry across a sector boundary.
    if !is_power_of_2(secsize) {
        return -1;
    }

    let datasize = round_down_512(secsize);
    // The first partition map entry lives one block in. For secsize below
    // 512 this re-reads block 0, exactly like mac.c; the bounds check below
    // then rejects the entry either way.
    let mut sec1 = [0u8; SECTOR_LEN];
    match rd.read((datasize / 512) as u64) {
        Some(d) => sec1.copy_from_slice(d),
        None => return -1,
    }
    let partoffset = secsize % 512;
    if partoffset + PART_SIZE as u32 > datasize {
        return -1;
    }

    // A power-of-two secsize that passes the check above is a multiple of
    // 512, so partoffset is 0 in every reachable case; the arithmetic is
    // kept to mirror mac.c bit for bit.
    let data: &[u8] = &sec1;
    let po = partoffset as usize;
    if be16(data, po + PART_SIGNATURE) != PARTITION_MAGIC {
        return 0; // not a MacOS disk
    }
    let map_count: u32 = be32(data, po + PART_MAP_COUNT);
    // mac.c reads the field into int and rejects negative (high bit set) and
    // DISK_MAX_PARTS-or-larger counts the same way.
    if (map_count as i32) < 0 || map_count >= DISK_MAX_PARTS {
        return 0;
    }

    let mut blocks_in_map = map_count as i32;
    if blocks_in_map >= limit {
        blocks_in_map = limit - 1;
    }

    #[cfg(CONFIG_PPC_PMAC)]
    let mut bootable = Bootable::default();

    // slot <= 255 and secsize <= 65535, so the product fits an i32 and
    // matches mac.c's int arithmetic bit for bit.
    let mut slot: i32 = 1;
    let mut sec = [0u8; SECTOR_LEN];
    while slot <= blocks_in_map {
        let pos: i32 = slot * (secsize as i32);
        match rd.read((pos / 512) as u64) {
            Some(d) => sec.copy_from_slice(d),
            None => return -4,
        }
        let data: &[u8] = &sec;
        let po = (pos % 512) as usize;
        if be16(data, po + PART_SIGNATURE) != PARTITION_MAGIC {
            break;
        }
        let from = be32(data, po + PART_START_BLOCK) as u64 * (secsize / 512) as u64;
        let size = be32(data, po + PART_BLOCK_COUNT) as u64 * (secsize / 512) as u64;
        let mut flags: i32 = 0;
        if type_is_linux_raid(&data[po + PART_TYPE..po + PART_TYPE + 32]) {
            flags |= ADDPART_FLAG_RAID;
        }
        #[cfg(CONFIG_PPC_PMAC)]
        if unsafe { mac_partition_rust_is_powermac() } {
            mac_ppc_goodness(
                slot,
                &data[po..po + PART_SIZE],
                &mut bootable.found_root,
                &mut bootable.found_root_goodness,
            );
        }
        w.push(Entry {
            number: slot,
            from,
            size,
            flags,
        });
        slot += 1;
    }

    #[cfg(CONFIG_PPC_PMAC)]
    if bootable.found_root_goodness != 0 {
        // SAFETY: the cfg gate matches mac.c's CONFIG_PPC_PMAC guard, so the
        // symbol exists in the kernel image exactly when the call is built.
        unsafe {
            note_bootable_part(_dev, bootable.found_root, bootable.found_root_goodness);
        }
    }

    1
}

/// Root guessing state; only the CONFIG_PPC_PMAC build touches it.
#[cfg(CONFIG_PPC_PMAC)]
#[derive(Default)]
struct Bootable {
    found_root: i32,
    found_root_goodness: i32,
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
        // buf is SECTOR_LEN writable bytes, per the rust_mac_parse contract.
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
pub unsafe extern "C" fn rust_mac_parse(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    limit: i32,
    dev: u32,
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
    let ret = parse(&mut rd, limit, dev, &mut w);
    // SAFETY: out_len is a valid pointer, per the function contract.
    unsafe { *out_len = w.len() };
    if w.is_full() {
        return -3;
    }
    ret
}
