// SPDX-License-Identifier: GPL-2.0
// Userspace harness: parses an image file with the same core the kernel uses.
//
// Build: rustc --edition 2024 -O atari_harness.rs -o atari_harness
use std::env;
use std::fs;

// `include!` would reject the module-level `//!` docs (E0753); a path module
// keeps the file byte-identical to the in-kernel one.
#[path = "../../../../../block/partitions/atari_rust.rs"]
mod atari_rust;

use atari_rust::{
    parse, Entry, SectorReader, Writer, EVENT_SLACK, KIND_LOG_BAD_FIRST, KIND_LOG_BAD_ID,
    KIND_LOG_MAX, KIND_LOG_READ_FAIL, KIND_MARK_AHDI, KIND_MARK_CLOSE, KIND_MARK_ICD_OPEN,
    KIND_MARK_NEWLINE, KIND_MARK_XGM_OPEN, KIND_PART, SECTOR_LEN,
};

struct VecReader {
    data: Vec<u8>,
    capacity: u64,
}

impl SectorReader for VecReader {
    fn read(&mut self, sector: u64) -> Option<&[u8]> {
        // Mirrors read_part_sector(): sectors at or past get_capacity() fail
        // even when the underlying image has more bytes.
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

// The marker and log strings are normalized copies of the ones the kernel
// shim prints, so each event becomes one comparison line. The normalization
// only strips the leading/trailing newlines the C strings carry; the shim in
// the kernel keeps the exact atari.c text.
fn print_event(e: Entry) {
    match e.kind {
        KIND_PART => println!("part {} {} {}", e.number, e.from, e.size),
        KIND_MARK_AHDI => println!("mark  AHDI"),
        KIND_MARK_XGM_OPEN => println!("mark  XGM<"),
        KIND_MARK_CLOSE => println!("mark  >"),
        KIND_MARK_ICD_OPEN => println!("mark  ICD<"),
        KIND_MARK_NEWLINE => println!("mark "),
        KIND_LOG_READ_FAIL => println!("log  block {} read failed", e.from),
        KIND_LOG_BAD_FIRST => {
            println!("log First sub-partition in extended partition is not valid!")
        }
        KIND_LOG_BAD_ID => println!("log ID of extended partition is not XGM!"),
        KIND_LOG_MAX => println!("log Maximum number of partitions reached!"),
        _ => println!("bad {}", e.kind),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: atari_harness <image> [capacity] [limit]");
        std::process::exit(2);
    }
    let capacity: u64 = args
        .get(2)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().unwrap())
        .unwrap_or_else(|| fs::metadata(&args[1]).unwrap().len() / SECTOR_LEN as u64);
    let limit: i32 = args
        .get(3)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().unwrap())
        .unwrap_or(256);
    let data = fs::read(&args[1]).expect("read image");
    let mut rd = VecReader { data, capacity };
    let mut buf = [Entry {
        number: 0,
        from: 0,
        size: 0,
        kind: 0,
    }; 256 + EVENT_SLACK];
    let mut w = Writer::new(&mut buf);
    let ret = parse(&mut rd, capacity, limit, &mut w);
    println!("ret {}", ret);
    println!("full {}", w.is_full());
    for i in 0..w.len() {
        print_event(buf[i]);
    }
}
