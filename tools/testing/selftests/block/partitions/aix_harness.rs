// SPDX-License-Identifier: GPL-2.0
// Userspace harness: parses an image file with the same core the kernel uses,
// then replays the event stream the way aix_rust_shim.c does, printing the
// same normalised shape as the C oracle.
//
// Build: rustc --edition 2024 -O aix_harness.rs -o aix_harness
use std::env;
use std::fs;

// `include!` would reject the module-level `//!` docs (E0753); a path
// module keeps the file byte-identical to the in-kernel one.
#[path = "../../../../../block/partitions/aix_rust.rs"]
mod aix_rust;

use aix_rust::{
    parse, Entry, LvInfo, SectorReader, Writer, KIND_HDR_UNSUPPORTED, KIND_HDR_VERSION, KIND_PART,
    KIND_WARN, LVNAME_BYTES, PVD_SIZE, SECTOR_LEN,
};

const NAME: &str = "loop0";

struct VecReader {
    data: Vec<u8>,
}

impl SectorReader for VecReader {
    fn read(&mut self, sector: u64) -> Option<&[u8]> {
        let off = (sector as usize).checked_mul(SECTOR_LEN)?;
        let end = off.checked_add(SECTOR_LEN)?;
        if end > self.data.len() {
            return None;
        }
        Some(&self.data[off..end])
    }
}

/// Replicates the seq_buf_printf() truncation semantics of lib/seq_buf.c:
/// the text is written into the remaining room and the length only advances
/// when the whole formatted text fit. Needed because the many_parts image
/// overruns the 4096-byte buffer.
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

    fn printf(&mut self, text: &str) {
        if self.len < self.buf.len() {
            let n = text.len();
            let w = n.min(self.buf.len() - self.len - 1);
            let start = self.len;
            self.buf[start..start + w].copy_from_slice(&text.as_bytes()[..w]);
            self.buf[start + w] = 0;
            if self.len + n < self.buf.len() {
                self.len += n;
            }
        }
    }

    fn text(&self) -> String {
        let end = self
            .buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.buf.len());
        String::from_utf8_lossy(&self.buf[..end]).into_owned()
    }
}

/// The "%s" of the C code stops at the first NUL.
fn cstr(name: &[u8]) -> &str {
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    std::str::from_utf8(&name[..end]).unwrap_or("")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: aix_harness <image> [capacity] [limit]");
        std::process::exit(2);
    }
    let data = fs::read(&args[1]).expect("read image");
    let mut capacity = (data.len() / SECTOR_LEN) as u64;
    let mut limit = 256i32;
    if args.len() > 2 {
        capacity = args[2].parse().expect("capacity");
    }
    if args.len() > 3 {
        limit = args[3].parse().expect("limit");
    }
    let mut rd = VecReader { data };

    let mut lvip = vec![
        LvInfo {
            pps_per_lv: 0,
            pps_found: 0,
            lv_is_contiguous: 0,
        };
        limit as usize
    ];
    let mut lvn = vec![0u8; LVNAME_BYTES];
    let mut pvd = vec![0u8; PVD_SIZE];
    let cap = limit as usize + 1024;
    let mut events = vec![
        Entry {
            number: 0,
            from: 0,
            size: 0,
            kind: 0,
            name: [0; 65],
            pps_found: 0,
        };
        cap
    ];
    let mut w = Writer::new(&mut events);
    let ret = parse(
        &mut rd,
        capacity,
        limit,
        Some(&mut lvip),
        Some(&mut lvn),
        Some(&mut pvd),
        &mut w,
    );
    let n_events = w.len();
    let full = w.is_full();
    drop(w);

    // Replay exactly like aix_rust_shim.c: warnings first (the C parser
    // prints them during the walk), then the pp_buf text and the part set.
    let mut ppbuf = SeqBuf::new();
    ppbuf.printf(&format!(" {}:", NAME));
    let mut parts = vec![[0u64; 2]; limit as usize];
    for i in 0..n_events {
        let e = events[i];
        match e.kind {
            KIND_PART => {
                if e.number >= 0 && e.number < limit {
                    parts[e.number as usize] = [e.from, e.size];
                    ppbuf.printf(&format!(" {}{}", NAME, e.number));
                }
                ppbuf.printf(&format!(
                    " <{}>
",
                    cstr(&e.name)
                ));
            }
            KIND_WARN => {
                let end = e.name.iter().position(|&b| b == 0).unwrap_or(64).min(64);
                println!(
                    "PRINTK partition {} ({} pp's found) is not contiguous",
                    std::str::from_utf8(&e.name[..end]).unwrap_or(""),
                    e.pps_found
                );
            }
            KIND_HDR_VERSION => {
                ppbuf.printf(&format!(
                    " AIX LVM header version {} found
",
                    e.from as u32
                ));
            }
            KIND_HDR_UNSUPPORTED => {
                ppbuf.printf(&format!(
                    " unsupported AIX LVM version {} found
",
                    e.from as i32
                ));
            }
            _ => {}
        }
    }
    println!("ret {}", ret);
    println!("full {}", full);
    println!("ppbuf {}", ppbuf.text());
    for (n, [from, size]) in parts.iter().enumerate().skip(1) {
        if *size != 0 {
            println!("p{} {} {}", n, from, size);
        }
    }
}
