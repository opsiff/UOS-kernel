// SPDX-License-Identifier: GPL-2.0
// Userspace harness: parses an image file with the same core the kernel uses,
// then replays the event stream the way efi_rust_shim.c does and prints a
// byte-safe normalised shape (hex) for the differential comparison. The
// warning stream carries the verbatim efi.c strings, so the comparison
// proves the parser's warn decision points and values against the C oracle.
// The shim's own copy of those strings is pinned separately: diff_efi.py
// gates the shim's syntax, and the 13 warn sites are audited against efi.c
// in the review trail.
//
// Build: rustc --edition 2024 -O efi_harness.rs -o efi_harness
use std::env;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

// The kernel crate surface efi_rust.rs links against, byte-identical to
// the in-tree modules via path references ('include!' would reject the
// module-level '//!' docs, E0753). The path modules sit at the top level
// because a #[path] inside an inline module resolves relative to a
// directory named after the module, not the file's directory.
extern crate self as kernel;

#[path = "../../../../../rust/kernel/algo/crc32table.rs"]
pub mod crc32table_impl;

#[path = "../../../../../rust/kernel/efi_guid.rs"]
pub mod efi_guid_impl;

pub mod algo {
    pub use crate::crc32table_impl as crc32table;
}

pub mod efi_guid {
    pub use crate::efi_guid_impl::*;
}

#[path = "../../../../../block/partitions/efi_rust.rs"]
mod efi_rust;

use efi_rust::{parse, CAlloc, Entry, ParseParams, SectorReader, WarnSink, Writer, SECTOR_LEN};

const NAME: &str = "loop0";
// KMALLOC_MAX_SIZE on x86_64: 1 << (MAX_PAGE_ORDER 10 + PAGE_SHIFT 12).
const KMALLOC_MAX: u64 = 1 << 22;

static ALT: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn free(p: *mut u8);
}

/// kmalloc model: libc malloc.
unsafe extern "C" fn h_alloc(_ctx: *mut core::ffi::c_void, size: usize) -> *mut u8 {
    // SAFETY: libc contract.
    unsafe { malloc(size) }
}

/// kfree model: libc free.
unsafe extern "C" fn h_free(_ctx: *mut core::ffi::c_void, p: *mut u8) {
    // SAFETY: p comes from h_alloc.
    unsafe { free(p) }
}

/// alternative_gpt_sector model: returns the sector the caller set.
unsafe extern "C" fn h_alt(_disk: *mut core::ffi::c_void, out: *mut u64) -> i32 {
    // SAFETY: the callback contract.
    unsafe { *out = ALT.load(Ordering::Relaxed) };
    0
}

/// The pr_warn stream, with the verbatim strings of efi.c.
unsafe extern "C" fn h_warn(_ctx: *mut core::ffi::c_void, code: u32, a: u64, b: u64) {
    match code {
        1 => {
            println!("GPT:Primary header LBA != Alt. header alternate_lba");
            println!("GPT:{a} != {b}");
        }
        2 => {
            println!("GPT:Primary header alternate_lba != Alt. header my_lba");
            println!("GPT:{a} != {b}");
        }
        3 => {
            println!("GPT:first_usable_lbas don't match.");
            println!("GPT:{a} != {b}");
        }
        4 => {
            println!("GPT:last_usable_lbas don't match.");
            println!("GPT:{a} != {b}");
        }
        5 => println!("GPT:disk_guids don't match."),
        6 => println!(
            "GPT:num_partition_entries don't match: 0x{:x} != 0x{:x}",
            a as u32, b as u32
        ),
        7 => println!(
            "GPT:sizeof_partition_entry values don't match: 0x{:x} != 0x{:x}",
            a as u32, b as u32
        ),
        8 => println!(
            "GPT:partition_entry_array_crc32 values don't match: 0x{:x} != 0x{:x}",
            a as u32, b as u32
        ),
        9 => {
            println!("GPT:Primary header thinks Alt. header is not at the end of the disk.");
            println!("GPT:{a} != {b}");
        }
        10 => {
            println!("GPT:Alternate GPT header not at the end of the disk.");
            println!("GPT:{a} != {b}");
        }
        11 => println!("GPT: Use GNU Parted to correct GPT errors."),
        12 => println!("Alternate GPT is invalid, using primary GPT."),
        13 => println!("Primary GPT is invalid, using alternate GPT."),
        _ => (),
    }
}

struct VecReader {
    data: Vec<u8>,
    capacity: u64,
}

impl SectorReader for VecReader {
    fn read(&mut self, sector: u64) -> Option<&[u8]> {
        // read_part_sector(): beyond end of device fails first.
        if sector >= self.capacity {
            return None;
        }
        let off = (sector as usize).checked_mul(SECTOR_LEN)?;
        let end = off.checked_add(SECTOR_LEN)?;
        if end > self.data.len() {
            return None;
        }
        Some(&self.data[off..end])
    }
}

/// Byte model of the seq_buf semantics of lib/seq_buf.c, like the other
/// partition harnesses: the text is written into the remaining room, the
/// length only advances when the whole formatted text fit, and on overflow
/// the length becomes the full buffer size with a forced NUL at the end.
struct SeqBuf {
    buf: Vec<u8>,
    len: usize,
}

impl SeqBuf {
    fn new() -> Self {
        SeqBuf {
            buf: vec![0u8; 4096],
            len: 0,
        }
    }

    fn printf(&mut self, text: &[u8]) {
        if self.len < self.buf.len() {
            let start = self.len;
            let w = text.len().min(self.buf.len() - start - 1);
            self.buf[start..start + w].copy_from_slice(&text[..w]);
            if start + text.len() < self.buf.len() {
                self.len = start + text.len();
                self.buf[self.len] = 0;
            } else {
                self.len = self.buf.len();
                self.buf[self.len - 1] = 0;
            }
        }
    }

    fn text(&self) -> Vec<u8> {
        let end = self
            .buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.buf.len());
        self.buf[..end].to_vec()
    }
}

fn hex(b: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &x in b {
        print!(
            "{}{}",
            HEX[(x >> 4) as usize] as char,
            HEX[(x & 0x0f) as usize] as char
        );
    }
}

fn arg<T: std::str::FromStr>(args: &[String], i: usize, dflt: T, what: &str) -> T {
    match args.get(i) {
        Some(s) => s.parse().unwrap_or_else(|_| panic!("bad arg {}", what)),
        None => dflt,
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: efi_harness <image> [capacity] [limit] [force_gpt] [ssz] [alt_sector]");
        std::process::exit(2);
    }
    let img = fs::read(&args[1]).expect("read image");
    let img_sectors = (img.len() / SECTOR_LEN) as u64;
    let capacity: u64 = arg(&args, 2, img_sectors, "capacity");
    let limit: i32 = arg(&args, 3, 256, "limit");
    let force_gpt: u32 = arg(&args, 4, 0, "force_gpt");
    let ssz: u32 = arg(&args, 5, 512, "ssz");
    let alt: u64 = arg(&args, 6, 0, "alt_sector");

    let scale = u64::from(ssz / 512);
    let last_lba = capacity * 512 / u64::from(ssz) - 1;
    let params = ParseParams {
        scale,
        ssz,
        total_sectors: capacity,
        last_lba,
        kmalloc_max: KMALLOC_MAX,
        limit,
    };
    let alloc = CAlloc::new(core::ptr::null_mut(), h_alloc, h_free);
    let warn = WarnSink::new(core::ptr::null_mut(), h_warn);
    let mut rd = VecReader {
        data: img,
        capacity,
    };
    let mut buf = vec![
        Entry {
            number: 0,
            from: 0,
            size: 0,
            flags: 0,
            uuid: [0; 37],
            volname: [0; 64],
            has_info: 0,
        };
        limit as usize
    ];
    let mut w = Writer::new(&mut buf);
    let mut pp = SeqBuf::new();
    // check_partition() prints the name first, then a digit-ending name
    // turns into "p" before any put_partition() call.
    pp.printf(format!(" {}:", NAME).as_bytes());

    let alt_fn: Option<unsafe extern "C" fn(*mut core::ffi::c_void, *mut u64) -> i32> = if alt != 0
    {
        ALT.store(alt, Ordering::Relaxed);
        Some(h_alt)
    } else {
        None
    };
    let ret = parse(
        &mut rd,
        &params,
        &alloc,
        &warn,
        force_gpt != 0,
        alt_fn,
        core::ptr::null_mut(),
        &mut w,
    );

    // Replay the event stream like efi_rust_shim.c.
    let mut parts = vec![(0u64, 0u64, 0i32, 0u8, [0u8; 37], [0u8; 64]); limit as usize];
    for i in 0..w.len() {
        let e = buf[i];
        if (e.number as i32) < limit {
            parts[e.number as usize] = (e.from, e.size, e.flags, e.has_info, e.uuid, e.volname);
            pp.printf(format!(" p{}", e.number).as_bytes());
        }
    }
    if ret == 1 {
        pp.printf(b"\n");
    }

    println!("ret {ret}");
    print!("ppbuf ");
    hex(&pp.text());
    println!();
    for i in 1..limit {
        let (from, size, flags, hi, uuid, volname) = parts[i as usize];
        print!("p{i} {from} {size} {flags} {hi} ");
        hex(&uuid);
        print!(" ");
        hex(&volname);
        println!();
    }
}
