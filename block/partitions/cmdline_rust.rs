// SPDX-License-Identifier: GPL-2.0
//! Command line partition table parser.
//!
//! The rules mirror block/partitions/cmdline.c one for one; comments here only
//! record why a rule exists or where behaviour is subtle. The whole
//! blkdevparts= tree lives in Rust behind an opaque handle; the shim only
//! holds the boot command line captured by __setup(), replays the partition
//! events, overlap warnings and diagnostic messages into the kernel state and
//! keeps the handle, so a RUST=y kernel runs no C parsing logic.

use core::ffi::{c_char, c_int, c_void, CStr};

use kernel::alloc::allocator::Kmalloc;
use kernel::alloc::flags::GFP_KERNEL;
use kernel::alloc::{Box, Vec};
use kernel::bindings;

/// `BDEVNAME_SIZE` from include/linux/blkdev.h; both name fields use it.
const BDEVNAME_SIZE: usize = 32;

// Partition flags (cmdline.c:24-25).
const PF_RDONLY: u32 = 0x01;
const PF_POWERUP_LOCK: u32 = 0x02;

// Diagnostic kinds replayed by the shim; cmdline_rust.h carries the C twins
// with the same numbers, keep both in sync.
const KIND_LOG_SIZE_INVALID: c_int = 0;
const KIND_LOG_FORMAT_INVALID: c_int = 1;
const KIND_LOG_NO_BDEV: c_int = 2;
const KIND_LOG_NO_PARTITION: c_int = 3;

// Warning kinds replayed by the shim; see cmdline_rust.h.
const KIND_WARN_HEADER: c_int = 0;
const KIND_WARN_OVERLAP: c_int = 1;

/// Diagnostic callback that replays cmdline.c's pr_warn() strings.
pub type LogFn = unsafe extern "C" fn(ctx: *mut c_void, kind: c_int);

/// Partition event callback: slot, first sector and length in sectors, the
/// PF_RDONLY flag and the NUL-terminated name.
pub type EmitFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    slot: c_int,
    from: u64,
    size: u64,
    ro: bool,
    name: *const u8,
);

/// Warning callback: the header once before the first overlap, then one call
/// per overlap with both names and the byte offsets cmdline.c prints.
pub type WarnFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    kind: c_int,
    name1: *const u8,
    from1: u64,
    size1: u64,
    name2: *const u8,
    from2: u64,
    size2: u64,
);

/// One subpartition, mirroring struct cmdline_subpart (cmdline.c:27-33).
struct Subpart {
    /// Partition name, such as 'rootfs'.
    name: [u8; BDEVNAME_SIZE],
    /// First byte of the partition; u64::MAX means "follow the previous end".
    from: u64,
    /// Length in bytes.
    size: u64,
    /// PF_* flags.
    flags: u32,
}

/// One block device entry, mirroring struct cmdline_parts (cmdline.c:35-40).
struct Device {
    /// Block device, such as 'mmcblk0'.
    name: [u8; BDEVNAME_SIZE],
    /// Subpartitions in command line order.
    subparts: Vec<Subpart, Kmalloc>,
}

/// The parsed blkdevparts= tree kept between calls.
struct Parts {
    devices: Vec<Device, Kmalloc>,
}

fn strscpy(dst: &mut [u8], src: &[u8]) {
    // strscpy() semantics for the 32-byte name fields: copy at most len-1
    // bytes and NUL-terminate (cmdline.c:80 and :131 ignore the return
    // value, so truncation is silent).
    let n = dst.len() - 1;
    let m = src.len().min(n);
    dst[..m].copy_from_slice(&src[..m]);
    dst[m] = 0;
}

fn name_eq(disk: &[u8], name: &[u8; BDEVNAME_SIZE]) -> bool {
    // strncmp(bdev, parts->name, sizeof(parts->name)) from
    // cmdline_parts_find() (cmdline.c:220): compare at most 32 bytes,
    // stopping at the first NUL on either side. Past the end of `disk`
    // the C string is NUL-terminated inside its 32-byte buffer, which the
    // unwrap_or(0) reproduces.
    for i in 0..BDEVNAME_SIZE {
        let d = disk.get(i).copied().unwrap_or(0);
        let n = name[i];
        if d != n {
            return false;
        }
        if d == 0 {
            return true;
        }
    }
    true
}

fn simple_strtoull(s: &[u8], mut i: usize) -> (u64, usize) {
    // Mirrors simple_strtoull(ptr, &endptr, 0) (lib/vsprintf.c:114): radix
    // autodetection via _parse_integer_fixup_radix() then digit accumulation
    // via _parse_integer() with saturation at ULLONG_MAX. Unlike the older
    // versions, this one does not skip leading whitespace
    // (lib/kstrtox.c:60-97).
    let mut base: u32 = 10;
    if s.get(i) == Some(&b'0') {
        if s.get(i + 1).is_some_and(|c| c.to_ascii_lowercase() == b'x')
            && s.get(i + 2).is_some_and(|c| c.is_ascii_hexdigit())
        {
            base = 16;
        } else {
            base = 8;
        }
    }
    if base == 16
        && s.get(i) == Some(&b'0')
        && s.get(i + 1).is_some_and(|c| c.to_ascii_lowercase() == b'x')
    {
        i += 2;
    }
    let mut res: u64 = 0;
    while let Some(&c) = s.get(i) {
        let lc = c.to_ascii_lowercase();
        let val: u32 = if c.is_ascii_digit() {
            (c - b'0') as u32
        } else if (b'a'..=b'f').contains(&lc) {
            (lc - b'a' + 10) as u32
        } else {
            break;
        };
        if val >= base {
            break;
        }
        if res & (!0u64 << 60) != 0 {
            // check_mul_overflow() / check_add_overflow() saturate at
            // ULLONG_MAX (lib/kstrtox.c:85-90).
            match res
                .checked_mul(base as u64)
                .and_then(|r| r.checked_add(val as u64))
            {
                Some(r) => res = r,
                None => res = u64::MAX,
            }
        } else {
            res = res * base as u64 + val as u64;
        }
        i += 1;
    }
    (res, i)
}

fn memparse(s: &[u8], i: usize) -> (u64, usize) {
    // memparse() from lib/cmdline.c:165: simple_strtoull() then one optional
    // K/M/G/T/P/E suffix, each << 10. The suffix is consumed only when at
    // least one digit was parsed; overflow saturates at ULLONG_MAX.
    let (mut ret, mut end) = simple_strtoull(s, i);
    let shl: u32 = match s.get(end).copied().unwrap_or(0) {
        b'E' | b'e' => 60,
        b'P' | b'p' => 50,
        b'T' | b't' => 40,
        b'G' | b'g' => 30,
        b'M' | b'm' => 20,
        b'K' | b'k' => 10,
        _ => 0,
    };
    if shl != 0 && end != i {
        // check_shl_overflow(ret, shl, &ret) (include/linux/overflow.h).
        ret = if ret >> (64 - shl) != 0 {
            u64::MAX
        } else {
            ret << shl
        };
        end += 1;
    }
    (ret, end)
}

fn strsep(s: &[u8], pos: Option<usize>, delim: u8) -> (Option<&[u8]>, Option<usize>) {
    // strsep() (lib/string.c): return the token before the delimiter and
    // advance past it; without a delimiter the whole remainder is the token
    // and the cursor becomes NULL, so the next call returns NULL. A NULL
    // cursor yields (None, None). A delimiter at the very end still yields
    // one final empty token, exactly like the C version.
    let p = match pos {
        Some(p) => p,
        None => return (None, None),
    };
    match s[p..].iter().position(|&c| c == delim) {
        Some(off) => (Some(&s[p..p + off]), Some(p + off + 1)),
        None => (Some(&s[p..]), None),
    }
}

fn strncmp2(s: &[u8], pos: usize, want: &[u8]) -> bool {
    // strncmp(partdef, "ro", 2) from parse_subpart() (cmdline.c:87, :92):
    // compare up to two bytes, stopping at the first NUL. Unlike the C
    // side, a cursor at or past the end of the token compares as NUL
    // instead of crashing (see the divergence note in parse_subpart()).
    for i in 0..2 {
        let c = s.get(pos + i).copied().unwrap_or(0);
        let w = want.get(i).copied().unwrap_or(0);
        if c != w {
            return false;
        }
        if c == 0 {
            return true;
        }
    }
    true
}

fn parse_subpart(tok: &[u8], log_ctx: *mut c_void, log: Option<LogFn>) -> Result<Subpart, ()> {
    // parse_subpart() (cmdline.c:42-103). The C version parses in place and
    // advances partdef through strsep()/memparse(); the Rust version tracks
    // the same position over the strsep() token slice, which carries the
    // same NUL-terminated content.
    let mut sub = Subpart {
        name: [0; BDEVNAME_SIZE],
        from: 0,
        size: 0,
        flags: 0,
    };
    let mut pos = 0;
    if tok.get(pos) == Some(&b'-') {
        sub.size = u64::MAX;
        pos += 1;
    } else {
        let (sz, p) = memparse(tok, pos);
        pos = p;
        sub.size = sz;
        if sub.size < bindings::PAGE_SIZE as u64 {
            if let Some(f) = log {
                // SAFETY: log_ctx is the shim's context, valid for the
                // whole call.
                unsafe { f(log_ctx, KIND_LOG_SIZE_INVALID) };
            }
            return Err(());
        }
    }
    if tok.get(pos) == Some(&b'@') {
        pos += 1;
        let (f, p) = memparse(tok, pos);
        pos = p;
        sub.from = f;
    } else {
        sub.from = u64::MAX;
    }
    if tok.get(pos) == Some(&b'(') {
        pos += 1;
        // strsep(&partdef, ")") (cmdline.c:69). The NULL arm below is
        // unreachable from the kernel like in cmdline.c (strsep returns the
        // remainder, never NULL, for a non-NULL cursor), kept for the
        // exact diagnostic string.
        //
        // Deliberate divergence: without a closing ')' strsep() sets
        // partdef itself to NULL, so cmdline.c:87 strncmp(partdef, "ro", 2)
        // dereferences NULL and a malformed blkdevparts= crashes the
        // RUST=n kernel at boot (C UB, reproduced with SIGSEGV on
        // "mmcblk0:1M(x"). The Rust side treats the missing ')' as the end
        // of the token, keeps the rest as the name and accepts the entry;
        // the differential suite covers this with dedicated C-UB cases.
        let (next, rest) = strsep(tok, Some(pos), b')');
        pos = rest.unwrap_or(tok.len());
        match next {
            Some(name) => strscpy(&mut sub.name, name),
            None => {
                if let Some(f) = log {
                    // SAFETY: same contract as above.
                    unsafe { f(log_ctx, KIND_LOG_FORMAT_INVALID) };
                }
                return Err(());
            }
        }
    } else {
        sub.name[0] = 0;
    }
    sub.flags = 0;
    if strncmp2(tok, pos, b"ro") {
        sub.flags |= PF_RDONLY;
        pos += 2;
    }
    if strncmp2(tok, pos, b"lk") {
        sub.flags |= PF_POWERUP_LOCK;
        // cmdline.c:94 advances partdef here too; the pointer is dead after
        // this check in both versions, so the Rust side drops the dead move.
    }
    Ok(sub)
}

fn parse_device(tok: &[u8], log_ctx: *mut c_void, log: Option<LogFn>) -> Result<Device, ()> {
    // parse_parts() (cmdline.c:116-162). The NULL arms mirror the C checks;
    // like there, they are unreachable for a non-NULL token.
    let mut dev = Device {
        name: [0; BDEVNAME_SIZE],
        subparts: Vec::new(),
    };
    let (name, rest) = strsep(tok, Some(0), b':');
    match name {
        Some(n) => strscpy(&mut dev.name, n),
        None => {
            if let Some(f) = log {
                // SAFETY: log_ctx is the shim's context, valid for the
                // whole call.
                unsafe { f(log_ctx, KIND_LOG_NO_BDEV) };
            }
            return Err(());
        }
    }
    let mut pos = rest;
    loop {
        let (sub_tok, nxt) = strsep(tok, pos, b',');
        pos = nxt;
        let sub_tok = match sub_tok {
            Some(t) => t,
            None => break,
        };
        let sub = parse_subpart(sub_tok, log_ctx, log)?;
        dev.subparts.push(sub, GFP_KERNEL).map_err(|_| ())?;
    }
    if dev.subparts.is_empty() {
        if let Some(f) = log {
            // SAFETY: same contract as above.
            unsafe { f(log_ctx, KIND_LOG_NO_PARTITION) };
        }
        return Err(());
    }
    Ok(dev)
}

fn parse_cmdline(cmdline: &[u8], log_ctx: *mut c_void, log: Option<LogFn>) -> Result<Parts, ()> {
    // cmdline_parts_parse() (cmdline.c:176-215). The kstrdup() copy is the
    // shim's business; the parser works on the duplicated buffer. On any
    // failure everything parsed so far is dropped, exactly like
    // cmdline_parts_free().
    let mut parts = Parts {
        devices: Vec::new(),
    };
    let mut pos = Some(0usize);
    loop {
        let (tok, nxt) = strsep(cmdline, pos, b';');
        pos = nxt;
        let tok = match tok {
            Some(t) => t,
            None => break,
        };
        let dev = parse_device(tok, log_ctx, log)?;
        parts.devices.push(dev, GFP_KERNEL).map_err(|_| ())?;
    }
    if parts.devices.is_empty() {
        if let Some(f) = log {
            // SAFETY: log_ctx is the shim's context, valid for the whole
            // call.
            unsafe { f(log_ctx, KIND_LOG_NO_PARTITION) };
        }
        return Err(());
    }
    Ok(parts)
}

fn find_device(parts: &Parts, disk: &[u8]) -> Option<usize> {
    // cmdline_parts_find() (cmdline.c:217-223).
    parts
        .devices
        .iter()
        .position(|dev| name_eq(disk, &dev.name))
}

fn has_overlaps(from: u64, size: u64, from2: u64, size2: u64) -> bool {
    // has_overlaps() (cmdline.c:289-306). from/size are the sector values
    // put_partition() stored and the additions happen in sector_t (u64)
    // width.
    let end = from + size;
    let end2 = from2 + size2;
    if from >= from2 && from < end2 {
        return true;
    }
    if end > from2 && end <= end2 {
        return true;
    }
    if from2 >= from && from2 < end {
        return true;
    }
    if end2 > from && end2 <= end {
        return true;
    }
    false
}

fn verifier(dev: &Device, emitted: usize, ctx: *mut c_void, warn: Option<WarnFn>) {
    // cmdline_parts_verifier() (cmdline.c:316-352). The shim sets has_info on
    // exactly the emitted slots, so the C double loop over has_info slots
    // reduces to the emitted prefix of the subpart list. The warning prints
    // the sector-truncated byte offsets, the (from >> 9) << 9 round trip of
    // cmdline.c:335-339.
    let f = match warn {
        Some(f) => f,
        None => return,
    };
    let mut header = true;
    for a in 0..emitted {
        let sa = &dev.subparts[a];
        let from_a = sa.from >> 9;
        let size_a = sa.size >> 9;
        for b in a + 1..emitted {
            let sb = &dev.subparts[b];
            let from_b = sb.from >> 9;
            let size_b = sb.size >> 9;
            if has_overlaps(from_a, size_a, from_b, size_b) {
                if header {
                    header = false;
                    // SAFETY: ctx is the shim's state and f is the shim
                    // callback, both valid for the whole call.
                    unsafe {
                        f(
                            ctx,
                            KIND_WARN_HEADER,
                            core::ptr::null(),
                            0,
                            0,
                            core::ptr::null(),
                            0,
                            0,
                        )
                    };
                }
                // SAFETY: same contract as above; the name fields are
                // NUL-terminated within their 32-byte arrays.
                unsafe {
                    f(
                        ctx,
                        KIND_WARN_OVERLAP,
                        sa.name.as_ptr(),
                        from_a << 9,
                        size_a << 9,
                        sb.name.as_ptr(),
                        from_b << 9,
                        size_b << 9,
                    )
                };
            }
        }
    }
}

fn emit_device(
    dev: &mut Device,
    disk_size: u64,
    limit: c_int,
    ctx: *mut c_void,
    emit: EmitFn,
) -> usize {
    // cmdline_parts_set() (cmdline.c:253-279). subpart->from and ->size are
    // mutated in place and the mutation persists across disks because the C
    // parser keeps bdev_parts alive; the Rust handle keeps the same Subpart
    // values for the same reason. The C return value (slot) is ignored by
    // cmdline_partition(); the emitted count is what the verifier needs.
    let mut from: u64 = 0;
    let mut slot: c_int = 1;
    let mut emitted = 0usize;
    for sub in &mut dev.subparts {
        if sub.from == u64::MAX {
            sub.from = from;
        } else {
            from = sub.from;
        }
        if from >= disk_size {
            break;
        }
        if sub.size > disk_size - from {
            sub.size = disk_size - from;
        }
        from += sub.size;
        // add_part() (cmdline.c:228-250) fails only when slot >= limit.
        if slot >= limit {
            break;
        }
        // SAFETY: ctx is the shim's state and emit is the shim callback,
        // both valid for the whole call; the name is NUL-terminated within
        // its 32-byte array.
        unsafe {
            emit(
                ctx,
                slot,
                sub.from >> 9,
                sub.size >> 9,
                sub.flags & PF_RDONLY != 0,
                sub.name.as_ptr(),
            )
        };
        slot += 1;
        emitted += 1;
    }
    emitted
}

/// Parses the blkdevparts= command line into an opaque handle kept by the
/// shim between calls.
///
/// # Safety
/// `cmdline` must point to a NUL-terminated string valid for the duration
/// of the call. `log` may be NULL, dropping the diagnostics.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_cmdline_parse(
    cmdline: *const u8,
    log_ctx: *mut c_void,
    log: Option<LogFn>,
) -> *mut c_void {
    if cmdline.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: cmdline is a valid NUL-terminated string per the contract.
    let bytes = unsafe { CStr::from_ptr(cmdline.cast::<c_char>()).to_bytes() };
    let parts = match parse_cmdline(bytes, log_ctx, log) {
        Ok(p) => p,
        Err(()) => return core::ptr::null_mut(),
    };
    let b = match Box::<Parts, Kmalloc>::new(parts, GFP_KERNEL) {
        Ok(b) => b,
        Err(_) => return core::ptr::null_mut(),
    };
    Box::into_raw(b).cast::<c_void>()
}

/// Emits the partitions of the device named `disk_name` and runs the
/// overlap verifier; returns 0 when the device is not in the table, 1
/// otherwise.
///
/// # Safety
/// `handle` must come from `rust_cmdline_parse()` and stay valid until
/// `rust_cmdline_free()`. `disk_name` must point to a NUL-terminated
/// `char[32]`. `warn` may be NULL, skipping the verifier.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_cmdline_emit(
    handle: *mut c_void,
    disk_name: *const u8,
    disk_size: u64,
    limit: c_int,
    ctx: *mut c_void,
    emit: Option<EmitFn>,
    warn: Option<WarnFn>,
) -> c_int {
    if handle.is_null() || disk_name.is_null() {
        return 0;
    }
    let emit = match emit {
        Some(f) => f,
        None => return 0,
    };
    // SAFETY: handle and disk_name are valid per the contract.
    let parts = unsafe { &mut *handle.cast::<Parts>() };
    let disk = unsafe { CStr::from_ptr(disk_name.cast::<c_char>()).to_bytes() };
    let idx = match find_device(parts, disk) {
        Some(i) => i,
        None => return 0,
    };
    let dev = &mut parts.devices[idx];
    let emitted = emit_device(dev, disk_size, limit, ctx, emit);
    verifier(dev, emitted, ctx, warn);
    1
}

/// Frees a handle returned by `rust_cmdline_parse()`.
///
/// # Safety
/// `handle` must be NULL or a value from `rust_cmdline_parse()` that has
/// not been freed yet and must not be used after the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_cmdline_free(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    // SAFETY: handle is a live value from rust_cmdline_parse(), per the
    // contract, and the Box takes ownership back exactly once.
    unsafe {
        drop(Box::<Parts, Kmalloc>::from_raw(handle.cast::<Parts>()));
    }
}
