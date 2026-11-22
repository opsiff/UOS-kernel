// SPDX-License-Identifier: GPL-2.0
// Userspace differential harness: drives the command-line partition parser
// through the same case files the C oracle reads and prints the identical
// event format.
//
// Build: rustc --edition 2024 -D warnings cmdline_kernel_shim.rs
//        (as crate kernel) then this file with --extern kernel=..., see
//        cmdline-run.sh.
use std::io::Write;
use std::sync::Mutex;

use core::ffi::c_void;

// `include!` would reject the module-level `//!` docs (E0753); a path
// module keeps the file byte-identical to the in-kernel one.
#[path = "../../../../../block/partitions/cmdline_rust.rs"]
mod cmdline_rust;

use cmdline_rust::{rust_cmdline_emit, rust_cmdline_free, rust_cmdline_parse};

// Event output buffer; the callbacks cannot capture state, so they stream
// lines through the global queue in the order the parser produces them.
static OUT: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn out(s: String) {
    OUT.lock().unwrap().push(s);
}

// Virtual kernel state, mirroring struct parsed_partitions the way the real
// shim fills it: put_partition() text, ADDPART_FLAG_READONLY, the volname
// strscpy() and has_info. The generator charset is pure ASCII, so the
// from_utf8_lossy() display below cannot diverge from the oracle's raw-byte
// printing; the kernel side copies bytes and is unaffected either way.
#[derive(Clone)]
struct Part {
    from: u64,
    size: u64,
    flags: i64,
    has_info: bool,
    volname: [u8; 64],
}

impl Default for Part {
    fn default() -> Self {
        Part {
            from: 0,
            size: 0,
            flags: 0,
            has_info: false,
            volname: [0; 64],
        }
    }
}

struct VState {
    put_name: String,
    parts: Vec<Part>,
    ppbuf: String,
}

static mut STATE: Option<VState> = None;

fn smut() -> &'static mut VState {
    // SAFETY: single-threaded harness; STATE is written once at start and
    // no reference to it outlives the call that created it.
    unsafe { (&mut *core::ptr::addr_of_mut!(STATE)).as_mut().unwrap() }
}

unsafe extern "C" fn log_cb(_ctx: *mut c_void, kind: core::ffi::c_int) {
    // The exact pr_warn() strings of cmdline.c, replayed like the shim does.
    let text = match kind {
        0 => "cmdline partition size is invalid.",
        1 => "cmdline partition format is invalid.",
        2 => "cmdline partition has no block device.",
        3 => "cmdline partition has no valid partition.",
        _ => return,
    };
    out(format!("warn {}", text));
}

unsafe extern "C" fn emit_cb(
    _ctx: *mut c_void,
    slot: core::ffi::c_int,
    from: u64,
    size: u64,
    ro: bool,
    name: *const u8,
) {
    let st = smut();
    let slot = slot as usize;
    // put_partition() text " %s%d".
    st.ppbuf.push_str(&format!(" {}{}", st.put_name, slot));
    st.parts[slot].from = from;
    st.parts[slot].size = size;
    if ro {
        st.parts[slot].flags |= 4; // ADDPART_FLAG_READONLY
    }
    // strscpy into the 64-byte volname.
    let mut volname = [0u8; 64];
    let mut n = 0;
    // SAFETY: name points to a NUL-terminated byte string for the duration
    // of the call, mirroring the real shim contract.
    unsafe {
        let mut i = 0;
        while *name.add(i) != 0 && i < 63 {
            volname[i] = *name.add(i);
            i += 1;
            n += 1;
        }
    }
    st.ppbuf
        .push_str(&format!("({})", String::from_utf8_lossy(&volname[..n])));
    st.parts[slot].volname = volname;
    st.parts[slot].has_info = true;
}

unsafe extern "C" fn warn_cb(
    _ctx: *mut c_void,
    kind: core::ffi::c_int,
    name1: *const u8,
    from1: u64,
    size1: u64,
    name2: *const u8,
    from2: u64,
    size2: u64,
) {
    if kind == 0 {
        out("warn Overlapping partitions are used in command line partitions.".to_string());
        out("warn Don't use filesystems on overlapping partitions:".to_string());
        return;
    }
    // SAFETY: name1/name2 are NUL-terminated byte strings for the duration
    // of the call, mirroring the real shim contract.
    let cstr = |p: *const u8| unsafe {
        let mut v = Vec::new();
        let mut i = 0;
        while *p.add(i) != 0 {
            v.push(*p.add(i));
            i += 1;
        }
        String::from_utf8_lossy(&v).to_string()
    };
    out(format!(
        "warn {}[{},{}] overlaps with {}[{},{}].",
        cstr(name1),
        from1,
        size1,
        cstr(name2),
        from2,
        size2
    ));
}

fn run_case(path: &str) {
    let data = std::fs::read(path).unwrap();
    let mut lines = data.split(|&b| b == b'\n');
    let cmdline = lines.next().unwrap_or(&[]).to_vec();
    let disks: Vec<(String, u64, i32)> = lines
        .filter(|l| !l.is_empty())
        .map(|l| {
            let s = String::from_utf8_lossy(l).to_string();
            let mut it = s.split_whitespace();
            let name = it.next().unwrap().to_string();
            let cap: u64 = it.next().unwrap().parse().unwrap();
            // Clamp like the oracle's state.limit clamp (1..256); the real
            // kernel always uses DISK_MAX_PARTS anyway.
            let limit: i32 = it.next().unwrap().parse::<i32>().unwrap().clamp(1, 256);
            (name, cap, limit)
        })
        .collect();

    // Mirror of cmdline_partition_rust() in the real shim: the boot command
    // line is captured once, parsed lazily on the first call and cleared
    // either way, so a failed parse returns -1 once and 0 afterwards.
    let mut cmdline_active = true;
    let mut handle: *mut c_void = core::ptr::null_mut();
    // SAFETY: the parser only touches STATE through the callbacks, which run
    // inside the single-threaded calls below.
    unsafe {
        STATE = Some(VState {
            put_name: String::new(),
            parts: vec![Part::default(); 256 + 1],
            ppbuf: String::new(),
        });
    }
    for (name, cap, limit) in &disks {
        let mut name_z = name.clone().into_bytes();
        name_z.push(0);
        let disk_size = cap << 9;
        // Mirror core.c check_partition(): the pp_buf prefix and the p trick.
        {
            let st = smut();
            st.parts = vec![Part::default(); (*limit as usize).max(1) + 1];
            st.ppbuf = format!(" {}:", name);
            let put = if name.ends_with(|c: char| c.is_ascii_digit()) {
                "p".to_string()
            } else {
                name.clone()
            };
            st.put_name = put;
        }
        let ret = if cmdline_active {
            if !handle.is_null() {
                // SAFETY: freeing the live handle exactly once.
                unsafe { rust_cmdline_free(handle) };
            }
            // SAFETY: cmdline is NUL-terminated and stays alive for the call.
            let mut cmdline_z = cmdline.clone();
            cmdline_z.push(0);
            handle = unsafe {
                rust_cmdline_parse(cmdline_z.as_ptr(), core::ptr::null_mut(), Some(log_cb))
            };
            cmdline_active = false;
            if handle.is_null() {
                -1
            } else {
                // SAFETY: handle is live; name_z is NUL-terminated.
                unsafe {
                    rust_cmdline_emit(
                        handle,
                        name_z.as_ptr(),
                        disk_size,
                        *limit,
                        core::ptr::null_mut(),
                        Some(emit_cb),
                        Some(warn_cb),
                    )
                }
            }
        } else if handle.is_null() {
            0
        } else {
            // SAFETY: handle is live; name_z is NUL-terminated.
            unsafe {
                rust_cmdline_emit(
                    handle,
                    name_z.as_ptr(),
                    disk_size,
                    *limit,
                    core::ptr::null_mut(),
                    Some(emit_cb),
                    Some(warn_cb),
                )
            }
        };
        if ret == 1 {
            smut().ppbuf.push('\n');
        }
        out(format!("ret {}", ret));
        {
            let st = smut();
            out(format!("pp {}", st.ppbuf));
            for (slot, p) in st.parts.iter().enumerate().skip(1) {
                if p.from != 0 || p.size != 0 || p.flags != 0 || p.has_info || p.volname[0] != 0 {
                    let vn = String::from_utf8_lossy(
                        &p.volname[..p.volname.iter().position(|&b| b == 0).unwrap_or(64)],
                    );
                    out(format!(
                        "E {} {} {} {} {} {}",
                        slot, p.from, p.size, p.flags, p.has_info as u8, vn
                    ));
                }
            }
        }
    }
    if !handle.is_null() {
        // SAFETY: freeing the live handle exactly once.
        unsafe { rust_cmdline_free(handle) };
    }
    let mut o = std::io::stdout().lock();
    for line in OUT.lock().unwrap().iter() {
        writeln!(o, "{}", line).unwrap();
    }
}

/// Entry point shared with the smoke wrapper.
pub fn cmdline_main() {
    let mut args = std::env::args();
    let _ = args.next();
    let path = args.next().expect("usage: cmdline_harness <case>");
    run_case(&path);
}

#[allow(dead_code)]
fn main() {
    cmdline_main();
}
