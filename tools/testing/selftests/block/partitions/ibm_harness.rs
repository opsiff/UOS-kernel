// SPDX-License-Identifier: GPL-2.0
// Userspace harness: parses an image file with the same core the kernel uses,
// then replays the event stream the way ibm_rust_shim.c does and prints a
// byte-safe normalised shape for the differential comparison (the pp_buf
// bytes are hex-encoded, so on-disk names with arbitrary bytes survive the
// comparison instead of being mangled by a text decode).
//
// Build: rustc --edition 2024 -O ibm_harness.rs -o ibm_harness
use std::env;
use std::fs;

// 'include!' would reject the module-level '//!' docs (E0753); a path module
// keeps the file byte-identical to the in-kernel one.
#[path = "../../../../../block/partitions/ibm_rust.rs"]
mod ibm_rust;

use ibm_rust::{
    parse, DasdInfo, Entry, SectorReader, Writer, DASD_VOL_ID_LEN, EVT_HEADER_CMS1,
    EVT_HEADER_CMS1_MDSK, EVT_HEADER_LNX1, EVT_HEADER_VOL1, EVT_NL, EVT_NONL, EVT_PART,
    LABEL_UNION_SIZE, SECTOR_LEN,
};

const NAME: &str = "loop0";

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

/// Byte model of the seq_buf semantics of lib/seq_buf.c: the text is written
/// into the remaining room, the length only advances when the whole
/// formatted text fit, and on overflow the length becomes the full buffer
/// size with a forced NUL at the end, after which nothing more is written.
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

/// The "%s" of the C code stops at the first NUL; the name stays raw bytes.
fn cstr(name: &[u8]) -> &[u8] {
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    &name[..end]
}

/// The "%8s" of the C code right-justifies the byte string in width 8.
fn pad8(name: &[u8]) -> Vec<u8> {
    let s = cstr(name);
    let mut out = Vec::with_capacity(8);
    if s.len() < 8 {
        out.extend(std::iter::repeat_n(b' ', 8 - s.len()));
    }
    out.extend_from_slice(s);
    out
}

fn arg<T: std::str::FromStr>(args: &[String], i: usize, what: &str) -> T {
    args.get(i)
        .unwrap_or_else(|| panic!("missing arg {}", what))
        .parse()
        .unwrap_or_else(|_| panic!("bad arg {}", what))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "usage: ibm_harness <image> [capacity] [limit] [blocksize] [nr_sectors] \
             [heads] [sectors] [cylinders] [cu_type dev_type label_block format \
             type4 kind4 fn_rc getgeo_rc]"
        );
        std::process::exit(2);
    }
    let data = fs::read(&args[1]).expect("read image");
    let mut capacity = (data.len() / SECTOR_LEN) as u64;
    let mut limit = 256i32;
    let mut blocksize: i32 = 512;
    let mut nr_sectors = capacity;
    let mut heads: u8 = 15;
    let mut sectors: u8 = 63;
    let mut cylinders: u16 = 0;
    let mut info: Option<DasdInfo> = None;
    let mut getgeo_rc: i32 = 0;
    if args.len() > 2 {
        capacity = arg(&args, 2, "capacity");
    }
    if args.len() > 3 {
        limit = arg(&args, 3, "limit");
    }
    if args.len() > 4 {
        blocksize = arg(&args, 4, "blocksize");
    }
    if args.len() > 5 {
        nr_sectors = arg(&args, 5, "nr_sectors");
    }
    if args.len() > 6 {
        heads = arg(&args, 6, "heads");
    }
    if args.len() > 7 {
        sectors = arg(&args, 7, "sectors");
    }
    if args.len() > 8 {
        cylinders = arg(&args, 8, "cylinders");
    }
    if args.len() > 16 {
        let mut kind = [0u8; 5];
        let type4 = args[13].as_bytes();
        // The oracle memcpy()s four bytes from the argv string, so a short
        // token is NUL-padded, matching the kernel's char type[4].
        let n4 = type4.len().min(4);
        kind[..n4].copy_from_slice(&type4[..n4]);
        kind[4] = arg::<u8>(&args, 14, "kind4");
        // The shim drops the info on fn() failure, exactly like ibm.c.
        if arg::<i32>(&args, 15, "fn_rc") == 0 {
            info = Some(DasdInfo {
                cu_type: arg(&args, 9, "cu_type"),
                dev_type: arg(&args, 10, "dev_type"),
                label_block: arg(&args, 11, "label_block"),
                format: arg(&args, 12, "format"),
                kind,
            });
        }
        getgeo_rc = arg(&args, 16, "getgeo_rc");
    }

    let mut rd = VecReader { data, capacity };
    let mut label = [0u8; LABEL_UNION_SIZE];
    let cap = limit as usize + 4;
    let mut events = vec![
        Entry {
            number: 0,
            from: 0,
            size: 0,
            kind: 0,
            name: [0; DASD_VOL_ID_LEN + 1],
        };
        cap
    ];
    let mut w = Writer::new(&mut events);
    // The shim bails before parsing on the same conditions ibm.c exits
    // early for: getgeo failure, a non-positive blocksize and an empty
    // device. All return 0 with no output.
    let ret = if getgeo_rc != 0 || blocksize <= 0 || nr_sectors == 0 {
        0
    } else {
        parse(
            &mut rd,
            heads,
            sectors,
            cylinders,
            blocksize,
            nr_sectors,
            limit,
            info.as_ref(),
            Some(&mut label),
            &mut w,
        )
    };
    let n_events = w.len();
    let full = w.is_full();
    drop(w);

    // Replay exactly like ibm_rust_shim.c.
    let mut ppbuf = SeqBuf::new();
    ppbuf.printf(&format!(" {}:", NAME).into_bytes());
    let mut parts = vec![[0u64; 2]; limit as usize];
    for i in 0..n_events {
        let e = events[i];
        match e.kind {
            EVT_HEADER_VOL1 => {
                ppbuf.printf(b"VOL1/");
                ppbuf.printf(&pad8(&e.name));
                ppbuf.printf(b":");
            }
            EVT_HEADER_LNX1 => {
                ppbuf.printf(b"LNX1/");
                ppbuf.printf(&pad8(&e.name));
                ppbuf.printf(b":");
            }
            EVT_HEADER_CMS1 => {
                ppbuf.printf(b"CMS1/");
                ppbuf.printf(&pad8(&e.name));
                ppbuf.printf(b":");
            }
            EVT_HEADER_CMS1_MDSK => {
                ppbuf.printf(b"CMS1/");
                ppbuf.printf(&pad8(&e.name));
                ppbuf.printf(b"(MDSK):");
            }
            EVT_NONL => {
                ppbuf.printf(b"(nonl)");
            }
            EVT_PART => {
                if e.number >= 0 && e.number < limit {
                    parts[e.number as usize] = [e.from, e.size];
                    ppbuf.printf(&format!(" {}{}", NAME, e.number).into_bytes());
                }
            }
            EVT_NL => {
                ppbuf.printf(b"\n");
            }
            _ => {}
        }
    }
    let text = ppbuf.text();
    let hex: String = text.iter().map(|b| format!("{:02x}", b)).collect();
    println!("ret {}", ret);
    println!("full {}", full);
    println!("ppbuf-hex {}", hex);
    for (n, [from, size]) in parts.iter().enumerate().skip(1) {
        if *size != 0 {
            println!("p{} {} {}", n, from, size);
        }
    }
}
