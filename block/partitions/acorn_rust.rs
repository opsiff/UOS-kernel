// SPDX-License-Identifier: GPL-2.0
//! Acorn (ADFS / RISCiX / ICS / PowerTec / EESOX) partition table parser.
//!
//! The rules mirror block/partitions/acorn.c one for one; comments here only
//! record why a rule exists or where behaviour is subtle. Field offsets come
//! from the struct layouts in acorn.c and include/uapi/linux/adfs_fs.h; the
//! constants below sit next to the offsets they describe instead of being
//! copied around.

use core::ffi::c_void;

/// Bytes of one logical sector used by the Acorn formats. acorn.c always
/// reads whole 512-byte sectors; the parser indexes sector buffers directly
/// and never dereferences a struct pointer, so unaligned images are safe.
pub const SECTOR_LEN: usize = 512;

// struct adfs_discrecord (include/uapi/linux/adfs_fs.h), read at
// ADFS_DR_OFFSET (0x1c0) inside the sector like acorn.c does.
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const ADFS_DR_OFF: usize = 0x1c0;
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const DR_SECSPERTRACK_OFF: usize = ADFS_DR_OFF + 1;
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const DR_HEADS_OFF: usize = ADFS_DR_OFF + 2;
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const DR_LOWSECTOR_OFF: usize = ADFS_DR_OFF + 8;
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const DR_DISC_SIZE_OFF: usize = ADFS_DR_OFF + 16;
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const DR_DISC_SIZE_HIGH_OFF: usize = ADFS_DR_OFF + 36;

// struct riscix_record / struct riscix_part (acorn.c): magic and date first,
// then eight 28-byte part entries.
#[cfg(all(
    CONFIG_ACORN_PARTITION_RISCIX,
    any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS)
))]
const RISCIX_MAGIC_OFF: usize = 0;
#[cfg(all(
    CONFIG_ACORN_PARTITION_RISCIX,
    any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS)
))]
const RISCIX_PART_OFF: usize = 8;
#[cfg(all(
    CONFIG_ACORN_PARTITION_RISCIX,
    any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS)
))]
const RISCIX_PART_LEN: usize = 28;
#[cfg(all(
    CONFIG_ACORN_PARTITION_RISCIX,
    any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS)
))]
const RISCIX_PART_START: usize = 0;
#[cfg(all(
    CONFIG_ACORN_PARTITION_RISCIX,
    any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS)
))]
const RISCIX_PART_LENGTH: usize = 4;
#[cfg(all(
    CONFIG_ACORN_PARTITION_RISCIX,
    any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS)
))]
const RISCIX_PART_ONE: usize = 8;
#[cfg(all(
    CONFIG_ACORN_PARTITION_RISCIX,
    any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS)
))]
const RISCIX_PART_NAME: usize = 12;
/// Bytes of one RISCiX part name; acorn.c prints it with %s, which over-reads
/// names that lack a NUL, so the shim bounds the replay at 16 bytes.
pub const RISCIX_NAME_LEN: usize = 16;
/// cpu_to_le32(0x4a657320), the on-disk RISCiX magic (" Jes").
#[cfg(all(
    CONFIG_ACORN_PARTITION_RISCIX,
    any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS)
))]
const RISCIX_MAGIC: u32 = 0x4a65_7320;

// struct linux_part (acorn.c), 12 bytes per entry.
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const LINUX_PART_LEN: usize = 12;
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const LINUX_MAGIC_OFF: usize = 0;
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const LINUX_START_OFF: usize = 4;
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const LINUX_NR_OFF: usize = 8;
/// cpu_to_le32(0xdeafa1de), on-disk magic of a native Linux partition.
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const LINUX_NATIVE_MAGIC: u32 = 0xdeaf_a1de;
/// cpu_to_le32(0xdeafab1e), on-disk magic of a Linux swap partition.
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const LINUX_SWAP_MAGIC: u32 = 0xdeaf_ab1e;

// struct ics_part (acorn.c), 8 bytes per entry.
#[cfg(CONFIG_ACORN_PARTITION_ICS)]
const ICS_PART_LEN: usize = 8;
#[cfg(CONFIG_ACORN_PARTITION_ICS)]
const ICS_PART_START: usize = 0;
#[cfg(CONFIG_ACORN_PARTITION_ICS)]
const ICS_PART_SIZE: usize = 4;
/// acorn.c starts the ICS checksum at this value and then subtracts the
/// stored checksum word at offset 508.
#[cfg(CONFIG_ACORN_PARTITION_ICS)]
const ICS_SUM_SEED: u32 = 0x5061_7274;
#[cfg(CONFIG_ACORN_PARTITION_ICS)]
const ICS_CSUM_OFF: usize = 508;
/// Number of ICS entries that fit in one sector; acorn.c reads past the
/// buffer on tables that fill the sector, here the loop ends at the sector
/// boundary (see the commit message).
#[cfg(CONFIG_ACORN_PARTITION_ICS)]
const ICS_MAX_ENTRIES: usize = SECTOR_LEN / ICS_PART_LEN;

// struct ptec_part (acorn.c), 28 bytes per entry, 12 entries.
#[cfg(CONFIG_ACORN_PARTITION_POWERTEC)]
const PTEC_PART_LEN: usize = 28;
#[cfg(CONFIG_ACORN_PARTITION_POWERTEC)]
const PTEC_PART_START: usize = 8;
#[cfg(CONFIG_ACORN_PARTITION_POWERTEC)]
const PTEC_PART_SIZE: usize = 12;
#[cfg(CONFIG_ACORN_PARTITION_POWERTEC)]
const PTEC_NR_PARTS: usize = 12;

// struct eesox_part (acorn.c), 32 bytes per entry, 8 entries, read from the
// decrypted 256-byte buffer.
#[cfg(CONFIG_ACORN_PARTITION_EESOX)]
const EESOX_PART_LEN: usize = 32;
#[cfg(CONFIG_ACORN_PARTITION_EESOX)]
const EESOX_PART_START: usize = 16;
#[cfg(CONFIG_ACORN_PARTITION_EESOX)]
const EESOX_NR_PARTS: usize = 8;
/// eesox_name from acorn.c, XORed with the first 256 sector bytes to
/// "decrypt" the table.
#[cfg(CONFIG_ACORN_PARTITION_EESOX)]
const EESOX_NAME: [u8; 16] = *b"Neil Critchell  ";

// Partition ids in the ADFS boot block switch (acorn.c).
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const PARTITION_RISCIX_MFM: u8 = 1;
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const PARTITION_RISCIX_SCSI: u8 = 2;
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
const PARTITION_LINUX: u8 = 9;

/// One partition event: the caller registers it through put_partition().
pub const EV_PART: u8 = 1;
/// One static text fragment event: the caller writes it to pp_buf verbatim.
pub const EV_TEXT: u8 = 2;
/// One RISCiX partition name event: the caller writes "(<name>)".
pub const EV_NAME: u8 = 3;

/// One event the C shim must replay in order. PART events become
/// put_partition() calls; TEXT and NAME events reproduce the seq_buf_puts
/// and seq_buf_printf calls of acorn.c. Unused fields are zero.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ev {
    /// EV_* kind.
    pub kind: u8,
    /// Payload length for TEXT and NAME events.
    pub tlen: u8,
    /// Slot number for PART events (the 1-based acorn.c slot counter).
    pub number: i32,
    /// First sector of the partition, in 512-byte sectors.
    pub from: u64,
    /// Length in 512-byte sectors.
    pub size: u64,
    /// Payload for TEXT and NAME events, NUL-terminated within 16 bytes.
    pub text: [u8; 16],
}

/// Reads a little-endian u32 at the given offset; all four bytes must be in
/// range.
pub fn le32(s: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([s[off], s[off + 1], s[off + 2], s[off + 3]])
}

/// Reads a little-endian u32 at the given offset, treating bytes past the end
/// of the sector as zero. acorn.c reads past the 512-byte sector buffer on
/// tables that fill the sector to the last byte; the zero extension bounds
/// those reads the same way the test sector cache does (see the commit
/// message).
pub fn le32_z(s: &[u8], off: usize) -> u32 {
    let byte = |i: usize| if i < SECTOR_LEN { s[i] } else { 0 };
    u32::from_le_bytes([byte(off), byte(off + 1), byte(off + 2), byte(off + 3)])
}

/// Sector source. Implementations may cache; the parser requires the returned
/// slice to be exactly SECTOR_LEN bytes.
pub trait SectorReader {
    /// Returns the 512-byte sector at the given number, or None on I/O error.
    fn read(&mut self, sector: u64) -> Option<&[u8]>;
}

/// Replays one full buffer of events; the kernel shim passes this so the
/// parser can flush through a small fixed buffer instead of one sized for
/// the worst case.
pub type FlushFn = unsafe extern "C" fn(ctx: *mut c_void, events: *const Ev, len: usize);

/// Collects events in emission order; the caller decides how to store them.
pub struct Writer<'a> {
    buf: &'a mut [Ev],
    len: usize,
    full: bool,
    ctx: *mut c_void,
    flush: Option<FlushFn>,
}

impl<'a> Writer<'a> {
    /// Creates a writer over a caller-owned buffer that must be able to hold
    /// every event of one parse; an overflow is reported through is_full().
    pub fn new(buf: &'a mut [Ev]) -> Self {
        Self {
            buf,
            len: 0,
            full: false,
            ctx: core::ptr::null_mut(),
            flush: None,
        }
    }

    /// Creates a writer that flushes full buffers through the callback, so
    /// the buffer only bounds the events replayed per callback invocation.
    pub fn new_flush(buf: &'a mut [Ev], ctx: *mut c_void, flush: FlushFn) -> Self {
        Self {
            buf,
            len: 0,
            full: false,
            ctx,
            flush: Some(flush),
        }
    }

    /// Number of events written so far.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when an event had to be dropped; the caller must treat the parse
    /// as failed rather than silently losing partitions or text.
    pub fn is_full(&self) -> bool {
        self.full
    }

    /// Emits one put_partition() event.
    pub fn part(&mut self, slot: i32, from: u64, size: u64) {
        self.push(Ev {
            kind: EV_PART,
            tlen: 0,
            number: slot,
            from,
            size,
            text: [0; 16],
        });
    }

    /// Emits one static pp_buf text fragment (at most 16 bytes).
    pub fn text(&mut self, s: &[u8]) {
        debug_assert!(s.len() <= 16);
        let mut text = [0u8; 16];
        text[..s.len()].copy_from_slice(s);
        self.push(Ev {
            kind: EV_TEXT,
            tlen: s.len() as u8,
            number: 0,
            from: 0,
            size: 0,
            text,
        });
    }

    /// Emits one RISCiX partition name (exactly RISCIX_NAME_LEN raw bytes;
    /// the caller formats "(<name>)" and bounds the %s replay).
    pub fn name(&mut self, n: &[u8]) {
        debug_assert!(n.len() == RISCIX_NAME_LEN);
        let mut text = [0u8; 16];
        text.copy_from_slice(n);
        self.push(Ev {
            kind: EV_NAME,
            tlen: RISCIX_NAME_LEN as u8,
            number: 0,
            from: 0,
            size: 0,
            text,
        });
    }

    /// Appends one event, flushing the buffer through the callback first
    /// when it is full, and dropping the event only when there is no
    /// callback.
    fn push(&mut self, e: Ev) {
        if self.len == self.buf.len() {
            if self.buf.is_empty() {
                self.full = true;
                return;
            }
            match self.flush {
                Some(f) => {
                    // SAFETY: ctx is the state pointer the shim passed to the
                    // entry point, and events points to len valid Ev entries
                    // within buf, per the function contract.
                    unsafe {
                        f(self.ctx, self.buf.as_ptr(), self.len);
                    }
                    self.buf[0] = e;
                    self.len = 1;
                }
                None => {
                    self.full = true;
                }
            }
        } else {
            self.buf[self.len] = e;
            self.len += 1;
        }
    }
}

/// adfs_checkbblk() of include/linux/adfs_fs.h: fold bytes 510..0 with an
/// 8-bit accumulate and compare the low byte against byte 511.
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
fn adfs_checkbblk(s: &[u8]) -> bool {
    let mut result: u32 = 0;
    for i in (0..511).rev() {
        result = (result & 0xff) + (result >> 8);
        result = result.wrapping_add(s[i] as u32);
    }
    (result & 0xff) != s[511] as u32
}

/// Shared first stage of adfspart_check_CUMANA() and adfspart_check_ADFS():
/// validates the boot block, emits the "[<name>]" marker and one partition,
/// and reports whether the disk record was accepted. Returns false when
/// acorn.c returns NULL from adfs_partition() (the caller breaks).
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
fn adfs_partition(
    w: &mut Writer<'_>,
    name: Option<&[u8]>,
    data: &[u8],
    first_sector: usize,
    slot: i32,
) -> bool {
    if adfs_checkbblk(data) {
        return false;
    }
    if le32(data, DR_DISC_SIZE_OFF) == 0 && le32(data, DR_DISC_SIZE_HIGH_OFF) == 0 {
        return false;
    }
    let nr_sects =
        le32(data, DR_DISC_SIZE_HIGH_OFF).wrapping_shl(23) | (le32(data, DR_DISC_SIZE_OFF) >> 9);
    if let Some(n) = name {
        w.text(n);
    }
    w.part(slot, first_sector as u64, nr_sects as u64);
    true
}

/// riscix_partition() of acorn.c. The first sector of the partition is
/// registered unconditionally (with the same zero size acorn.c passes when
/// CUMANA calls it, and with the real size when ADFS does), then the eight
/// sub-partitions follow when the record magic matches.
#[cfg(all(
    CONFIG_ACORN_PARTITION_RISCIX,
    any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS)
))]
fn riscix_partition<R: SectorReader>(
    rd: &mut R,
    w: &mut Writer<'_>,
    first_sect: usize,
    mut slot: i32,
    nr_sects: usize,
) -> i32 {
    let mut sec = [0u8; SECTOR_LEN];
    let Some(d) = rd.read(first_sect as u64) else {
        return -1;
    };
    sec.copy_from_slice(d);
    w.text(b" [RISCiX]");
    if le32(&sec, RISCIX_MAGIC_OFF) == RISCIX_MAGIC {
        let size = nr_sects.min(2);
        w.text(b" <");
        w.part(slot, first_sect as u64, size as u64);
        slot += 1;
        for part in 0..8 {
            let off = RISCIX_PART_OFF + part * RISCIX_PART_LEN;
            let one = le32(&sec, off + RISCIX_PART_ONE);
            let name = &sec[off + RISCIX_PART_NAME..off + RISCIX_PART_NAME + RISCIX_NAME_LEN];
            if one != 0 && name[..4] != *b"All\0" {
                w.part(
                    slot,
                    le32(&sec, off + RISCIX_PART_START) as u64,
                    le32(&sec, off + RISCIX_PART_LENGTH) as u64,
                );
                slot += 1;
                w.name(name);
            }
        }
        w.text(b" >\n");
    } else {
        w.part(slot, first_sect as u64, nr_sects as u64);
        slot += 1;
    }
    slot
}

/// linux_partition() of acorn.c. The first sector of the partition is
/// registered unconditionally (zero-sized from CUMANA, real-sized from
/// ADFS), then the 12-byte entries of the sector are walked while their
/// magic marks native Linux or swap partitions.
#[cfg(any(CONFIG_ACORN_PARTITION_CUMANA, CONFIG_ACORN_PARTITION_ADFS))]
fn linux_partition<R: SectorReader>(
    rd: &mut R,
    w: &mut Writer<'_>,
    first_sect: usize,
    mut slot: i32,
    nr_sects: usize,
    limit: i32,
) -> i32 {
    let size = nr_sects.min(2);
    w.text(b" [Linux]");
    w.part(slot, first_sect as u64, size as u64);
    slot += 1;
    let mut sec = [0u8; SECTOR_LEN];
    let Some(d) = rd.read(first_sect as u64) else {
        return -1;
    };
    sec.copy_from_slice(d);
    w.text(b" <");
    // acorn.c walks linuxp past the sector on tables that fill it; the
    // zero extension ends the walk one entry past the last in-bounds slot,
    // and the +2 cap is that end (see the commit message).
    for i in 0..(SECTOR_LEN / LINUX_PART_LEN + 2) {
        let magic = le32_z(&sec, i * LINUX_PART_LEN + LINUX_MAGIC_OFF);
        if magic != LINUX_NATIVE_MAGIC && magic != LINUX_SWAP_MAGIC {
            break;
        }
        if slot == limit {
            break;
        }
        let start = le32_z(&sec, i * LINUX_PART_LEN + LINUX_START_OFF);
        let nr = le32_z(&sec, i * LINUX_PART_LEN + LINUX_NR_OFF);
        w.part(
            slot,
            first_sect.wrapping_add(start as usize) as u64,
            nr as u64,
        );
        slot += 1;
    }
    w.text(b" >");
    slot
}

/// adfspart_check_ICSLinux() of acorn.c: the first sector of the partition
/// starts with "LinuxPart".
#[cfg(CONFIG_ACORN_PARTITION_ICS)]
fn ics_linux<R: SectorReader>(rd: &mut R, block: u64) -> bool {
    let mut sec = [0u8; SECTOR_LEN];
    let Some(d) = rd.read(block) else {
        return false;
    };
    sec.copy_from_slice(d);
    sec[..9] == *b"LinuxPart"
}

/// valid_ics_sector() of acorn.c: byte sum over the first 508 bytes, minus
/// the stored checksum word at offset 508. unsigned long arithmetic on a
/// 64-bit kernel; the == 0 verdict is identical on 32-bit kernels because
/// the value range can never wrap a whole 2^32.
#[cfg(CONFIG_ACORN_PARTITION_ICS)]
fn valid_ics_sector(s: &[u8]) -> bool {
    let mut sum: u64 = ICS_SUM_SEED as u64;
    for i in 0..508 {
        sum = sum.wrapping_add(s[i] as u64);
    }
    sum = sum.wrapping_sub(le32(s, ICS_CSUM_OFF) as u64);
    sum == 0
}

/// adfspart_check_ICS() of acorn.c. Sizes are signed on the disk: negative
/// ones mark non-ADFS partitions whose first sector is probed for a Linux
/// label and skipped on a match, exactly like acorn.c.
#[cfg(CONFIG_ACORN_PARTITION_ICS)]
pub fn parse_ics<R: SectorReader>(rd: &mut R, w: &mut Writer<'_>, limit: i32) -> i32 {
    let mut sec = [0u8; SECTOR_LEN];
    let Some(d) = rd.read(0) else {
        return -1;
    };
    sec.copy_from_slice(d);
    if !valid_ics_sector(&sec) {
        return 0;
    }
    w.text(b" [ICS]");
    let mut slot: i32 = 1;
    for i in 0..ICS_MAX_ENTRIES {
        let size_le = le32_z(&sec, i * ICS_PART_LEN + ICS_PART_SIZE);
        if size_le == 0 {
            break;
        }
        let mut start = le32_z(&sec, i * ICS_PART_LEN + ICS_PART_START);
        let mut size = size_le as i32; /* yes, signed. */
        if slot == limit {
            break;
        }
        if size < 0 {
            size = size.wrapping_neg();
            if size > 1 && ics_linux(rd, start as u64) {
                start = start.wrapping_add(1);
                size -= 1;
            }
        }
        if size != 0 {
            w.part(slot, start as u64, size as u64);
            slot += 1;
        }
    }
    w.text(b"\n");
    1
}

/// valid_ptec_sector() of acorn.c: a PC/BIOS boot signature rejects the
/// table, otherwise the low byte of the 511-byte sum must equal byte 511.
#[cfg(CONFIG_ACORN_PARTITION_POWERTEC)]
fn valid_ptec_sector(s: &[u8]) -> bool {
    if s[510] == 0x55 && s[511] == 0xaa {
        return false;
    }
    let mut checksum: u8 = 0x2a;
    for i in 0..511 {
        checksum = checksum.wrapping_add(s[i]);
    }
    checksum == s[511]
}

/// adfspart_check_POWERTEC() of acorn.c.
#[cfg(CONFIG_ACORN_PARTITION_POWERTEC)]
pub fn parse_powertec<R: SectorReader>(rd: &mut R, w: &mut Writer<'_>) -> i32 {
    let mut sec = [0u8; SECTOR_LEN];
    let Some(d) = rd.read(0) else {
        return -1;
    };
    sec.copy_from_slice(d);
    if !valid_ptec_sector(&sec) {
        return 0;
    }
    w.text(b" [POWERTEC]");
    let mut slot: i32 = 1;
    for i in 0..PTEC_NR_PARTS {
        let start = le32(&sec, i * PTEC_PART_LEN + PTEC_PART_START);
        let size = le32(&sec, i * PTEC_PART_LEN + PTEC_PART_SIZE);
        if size != 0 {
            w.part(slot, start as u64, size as u64);
            slot += 1;
        }
    }
    w.text(b"\n");
    1
}

/// adfspart_check_EESOX() of acorn.c. The table only stores start addresses,
/// so each entry spans to the next start and the last one to the end of the
/// disk.
#[cfg(CONFIG_ACORN_PARTITION_EESOX)]
pub fn parse_eesox<R: SectorReader>(rd: &mut R, w: &mut Writer<'_>, capacity: u64) -> i32 {
    let mut sec = [0u8; SECTOR_LEN];
    let Some(d) = rd.read(7) else {
        return -1;
    };
    sec.copy_from_slice(d);
    let mut buffer = [0u8; 256];
    for i in 0..256 {
        buffer[i] = sec[i] ^ EESOX_NAME[i & 15];
    }
    let mut start: u64 = 0;
    let mut slot: i32 = 1;
    let mut i: usize = 0;
    while i < EESOX_NR_PARTS {
        let off = i * EESOX_PART_LEN;
        if buffer[off..off + 6] != *b"Eesox\0" {
            break;
        }
        let next = le32(&buffer, off + EESOX_PART_START) as u64;
        if i != 0 {
            w.part(slot, start, next.wrapping_sub(start));
            slot += 1;
        }
        start = next;
        i += 1;
    }
    if i != 0 {
        let size = capacity;
        // acorn.c still bumps slot here, but the value dies with the
        // function, so the increment is dropped.
        w.part(slot, start, size.wrapping_sub(start));
        w.text(b"\n");
    }
    if i != 0 {
        1
    } else {
        0
    }
}

/// adfspart_check_CUMANA() of acorn.c. The do-while walks the ADFS boot
/// blocks; each iteration advances slot by at least one, so the slot ==
/// limit check ends the walk within limit reads. The cap is the acorn.c
/// over-read guard: sub-parsers can jump slot past limit and the C loop
/// would then read forever (see the commit message).
#[cfg(CONFIG_ACORN_PARTITION_CUMANA)]
pub fn parse_cumana<R: SectorReader>(rd: &mut R, w: &mut Writer<'_>, limit: i32) -> i32 {
    let mut first_sector: usize = 0;
    let mut start_blk: u32 = 0;
    let mut first: bool = true;
    let mut slot: i32 = 1;
    let mut name: Option<&[u8]> = Some(b" [CUMANA/ADFS]");
    for _ in 0..limit.max(1) {
        let mut sec = [0u8; SECTOR_LEN];
        let s = (start_blk.wrapping_mul(2)).wrapping_add(6) as u64;
        let Some(d) = rd.read(s) else {
            return -1;
        };
        sec.copy_from_slice(d);
        if slot == limit {
            break;
        }
        if !adfs_partition(w, name, &sec, first_sector, slot) {
            break;
        }
        name = None;
        slot += 1;
        let heads_add = if sec[DR_LOWSECTOR_OFF] & 0x40 != 0 {
            1
        } else {
            0
        };
        let nr_sects = {
            let v = (sec[0x1fd] as u32).wrapping_add((sec[0x1fe] as u32).wrapping_shl(8));
            v.wrapping_mul(sec[DR_HEADS_OFF] as u32 + heads_add)
                .wrapping_mul(sec[DR_SECSPERTRACK_OFF] as u32)
        };
        if nr_sects == 0 {
            break;
        }
        first = false;
        first_sector = first_sector.wrapping_add(nr_sects as usize);
        start_blk = start_blk.wrapping_add(nr_sects >> 1);
        // acorn.c zeroes nr_sects before the switch ("hmm - should be
        // partition size"), so the sub-parsers always see a zero size here.
        match sec[0x1fc] & 15 {
            PARTITION_RISCIX_SCSI => {
                #[cfg(CONFIG_ACORN_PARTITION_RISCIX)]
                {
                    slot = riscix_partition(rd, w, first_sector, slot, 0);
                }
            }
            PARTITION_LINUX => {
                slot = linux_partition(rd, w, first_sector, slot, 0, limit);
            }
            _ => {}
        }
        if slot == -1 {
            return -1;
        }
    }
    if first {
        0
    } else {
        1
    }
}

/// adfspart_check_ADFS() of acorn.c. Sub-parser errors are ignored here,
/// exactly like acorn.c drops the riscix_partition() and linux_partition()
/// return values.
#[cfg(CONFIG_ACORN_PARTITION_ADFS)]
pub fn parse_adfs<R: SectorReader>(
    rd: &mut R,
    w: &mut Writer<'_>,
    capacity: u64,
    limit: i32,
) -> i32 {
    let mut sec = [0u8; SECTOR_LEN];
    let Some(d) = rd.read(6) else {
        return -1;
    };
    sec.copy_from_slice(d);
    let mut slot: i32 = 1;
    if !adfs_partition(w, Some(b" [ADFS]"), &sec, 0, slot) {
        return 0;
    }
    slot += 1;
    let heads = sec[DR_HEADS_OFF] as usize + (((sec[DR_LOWSECTOR_OFF] >> 6) & 1) as usize);
    let sectscyl = (sec[DR_SECSPERTRACK_OFF] as usize).wrapping_mul(heads);
    let start_sect = {
        let v = ((sec[0x1fe] as usize) << 8) + (sec[0x1fd] as usize);
        v.wrapping_mul(sectscyl)
    };
    let id = sec[0x1fc] & 15;
    // acorn.c stores the u64 sector_t difference back into unsigned long,
    // truncating on 32-bit kernels; usize reproduces that width.
    let nr_sects = capacity.wrapping_sub(start_sect as u64) as usize;
    if start_sect != 0 {
        match id {
            PARTITION_RISCIX_SCSI | PARTITION_RISCIX_MFM => {
                #[cfg(CONFIG_ACORN_PARTITION_RISCIX)]
                {
                    let _ = riscix_partition(rd, w, start_sect, slot, nr_sects);
                }
            }
            PARTITION_LINUX => {
                let _ = linux_partition(rd, w, start_sect, slot, nr_sects, limit);
            }
            _ => {}
        }
    }
    w.text(b"\n");
    1
}

// --- FFI glue -------------------------------------------------------------
//
// The kernel keeps its own state type (parsed_partitions) and sector cache,
// so both are reached through callbacks. Keeping this boundary small is what
// lets the parser above be tested byte-for-byte from userspace.

/// Reads one 512-byte sector into out; returns false on I/O error.
pub type ReadSectorFn = unsafe extern "C" fn(ctx: *mut c_void, sector: u64, out: *mut u8) -> bool;

/// Callback reader over the kernel sector cache.
pub struct CReader {
    ctx: *mut c_void,
    read: ReadSectorFn,
    buf: [u8; SECTOR_LEN],
}

impl SectorReader for CReader {
    fn read(&mut self, sector: u64) -> Option<&[u8]> {
        // SAFETY: ctx and read stay valid for the duration of the call and
        // buf is SECTOR_LEN writable bytes, per the rust_adfspart_check_*
        // contracts.
        let ok = unsafe { (self.read)(self.ctx, sector, self.buf.as_mut_ptr()) };
        if ok {
            Some(&self.buf[..])
        } else {
            None
        }
    }
}

/// Entry point called from the C shim for the ICS variant.
///
/// # Safety
/// ctx/read/flush must stay valid for the duration of the call, out must
/// point to cap writable Ev slots and out_len must be a valid pointer.
#[cfg(CONFIG_ACORN_PARTITION_ICS)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_adfspart_check_ICS(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    flush: Option<FlushFn>,
    limit: i32,
    out: *mut Ev,
    cap: i32,
    out_len: *mut usize,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
    let flush = match flush {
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
    // SAFETY: the caller guarantees out points to cap writable Ev slots and
    // out_len is a valid pointer, per the function contract.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
    let mut w = Writer::new_flush(out_slice, ctx, flush);
    let ret = parse_ics(&mut rd, &mut w, limit);
    // SAFETY: out_len is a valid pointer, per the function contract.
    unsafe {
        *out_len = w.len();
    }
    if w.is_full() {
        return -3;
    }
    ret
}

/// Entry point called from the C shim for the PowerTec variant.
///
/// # Safety
/// ctx/read/flush must stay valid for the duration of the call, out must
/// point to cap writable Ev slots and out_len must be a valid pointer.
#[cfg(CONFIG_ACORN_PARTITION_POWERTEC)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_adfspart_check_POWERTEC(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    flush: Option<FlushFn>,
    out: *mut Ev,
    cap: i32,
    out_len: *mut usize,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
    let flush = match flush {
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
    // SAFETY: the caller guarantees out points to cap writable Ev slots and
    // out_len is a valid pointer, per the function contract.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
    let mut w = Writer::new_flush(out_slice, ctx, flush);
    let ret = parse_powertec(&mut rd, &mut w);
    // SAFETY: out_len is a valid pointer, per the function contract.
    unsafe {
        *out_len = w.len();
    }
    if w.is_full() {
        return -3;
    }
    ret
}

/// Entry point called from the C shim for the EESOX variant.
///
/// # Safety
/// ctx/read/flush must stay valid for the duration of the call, out must
/// point to cap writable Ev slots and out_len must be a valid pointer.
#[cfg(CONFIG_ACORN_PARTITION_EESOX)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_adfspart_check_EESOX(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    flush: Option<FlushFn>,
    capacity: u64,
    out: *mut Ev,
    cap: i32,
    out_len: *mut usize,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
    let flush = match flush {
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
    // SAFETY: the caller guarantees out points to cap writable Ev slots and
    // out_len is a valid pointer, per the function contract.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
    let mut w = Writer::new_flush(out_slice, ctx, flush);
    let ret = parse_eesox(&mut rd, &mut w, capacity);
    // SAFETY: out_len is a valid pointer, per the function contract.
    unsafe {
        *out_len = w.len();
    }
    if w.is_full() {
        return -3;
    }
    ret
}

/// Entry point called from the C shim for the Cumana variant.
///
/// # Safety
/// ctx/read/flush must stay valid for the duration of the call, out must
/// point to cap writable Ev slots and out_len must be a valid pointer.
#[cfg(CONFIG_ACORN_PARTITION_CUMANA)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_adfspart_check_CUMANA(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    flush: Option<FlushFn>,
    limit: i32,
    out: *mut Ev,
    cap: i32,
    out_len: *mut usize,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
    let flush = match flush {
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
    // SAFETY: the caller guarantees out points to cap writable Ev slots and
    // out_len is a valid pointer, per the function contract.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
    let mut w = Writer::new_flush(out_slice, ctx, flush);
    let ret = parse_cumana(&mut rd, &mut w, limit);
    // SAFETY: out_len is a valid pointer, per the function contract.
    unsafe {
        *out_len = w.len();
    }
    if w.is_full() {
        return -3;
    }
    ret
}

/// Entry point called from the C shim for the ADFS variant.
///
/// # Safety
/// ctx/read/flush must stay valid for the duration of the call, out must
/// point to cap writable Ev slots and out_len must be a valid pointer.
#[cfg(CONFIG_ACORN_PARTITION_ADFS)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_adfspart_check_ADFS(
    ctx: *mut c_void,
    read: Option<ReadSectorFn>,
    flush: Option<FlushFn>,
    capacity: u64,
    limit: i32,
    out: *mut Ev,
    cap: i32,
    out_len: *mut usize,
) -> i32 {
    let read = match read {
        Some(f) => f,
        None => return 0,
    };
    let flush = match flush {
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
    // SAFETY: the caller guarantees out points to cap writable Ev slots and
    // out_len is a valid pointer, per the function contract.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out, cap as usize) };
    let mut w = Writer::new_flush(out_slice, ctx, flush);
    let ret = parse_adfs(&mut rd, &mut w, capacity, limit);
    // SAFETY: out_len is a valid pointer, per the function contract.
    unsafe {
        *out_len = w.len();
    }
    if w.is_full() {
        return -3;
    }
    ret
}
