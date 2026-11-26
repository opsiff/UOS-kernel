// SPDX-License-Identifier: GPL-2.0

//! Fault injection framework: the per-attribute fail decision.
//!
//! Counterpart of C's lib/fault-inject.c, the decision engine behind
//! every struct fault_attr consumer (kernel/fail_function.c,
//! mm/fail_page_alloc.c, mm/failslab.c, mm/mempool.c, the block layer,
//! sunrpc and 20 further in-tree files). The five entry points
//! (setup_fault_attr, should_fail_ex, should_fail,
//! fault_create_debugfs_attr, fault_config_init) keep the C ABI:
//! lib/fault-inject.c forwards each of them to its _rs counterpart here
//! under CONFIG_RUST and keeps the original C implementation under #else
//! for CONFIG_RUST=n, the A2 shape of the project's lib harvest candidates
//! scheme (its section 1). Four of them (setup_fault_attr, should_fail,
//! fault_create_debugfs_attr, fault_config_init) are EXPORT_SYMBOL_GPL;
//! should_fail_ex is not exported. All four exports are GPL-only, so the
//! end state is whole-file deletion once the consumers are migrated.
//!
//! # What stays C-side
//!
//! Two pieces have no Rust home yet and keep a C implementation in
//! rust/helpers/fault_inject.c, which is only compiled into
//! CONFIG_RUST=y builds:
//!
//! 1. The per-CPU struct rnd_state plus fault_prandom_u32_below_100()
//!    (lib/fault-inject.c lines 17-31): DEFINE_PER_CPU storage cannot be
//!    expressed from Rust, so the state and the Tausworthe step stay in
//!    the helper and this module draws the value through
//!    bindings::fault_prandom_u32_below_100().
//! 2. The configfs registration machinery (lib/fault-inject.c lines
//!    284-463): fault_config_init() builds a struct config_item_type from
//!    macro-generated configfs_attribute entries, a nested initializer
//!    surface bindgen cannot express. fault_config_init_rs() forwards to
//!    bindings::fault_config_init_impl(), which keeps the C attribute
//!    table. CONFIG_FAULT_INJECTION_CONFIGFS is disabled in every project
//!    build configuration, so this face stays on the C side until a
//!    configuration enables it.
//!
//! # Removal path
//!
//! The C implementation can be deleted once consumers no longer reference
//! it in the CONFIG_RUST=n configuration. Each criterion is rerunnable on
//! the tree:
//!
//! 1. No call sites left: git grep -nwE -e should_fail -e setup_fault_attr
//!    over '*.c' '*.h' must show only include/linux/fault-inject.h,
//!    lib/fault-inject.c and pure comment or doc mentions.
//! 2. The object is no longer built: git grep -n fault-inject.o over
//!    lib/Makefile must print nothing.
//! 3. The declarations are gone: git grep -nw should_fail over '*.h'
//!    must print nothing.
//! 4. The transitional _rs names are gone: git grep -n _rs over rust/
//!    and lib/ must print nothing for this unit, and the transition-symbol
//!    registry entries are removed.
//! 5. Module ABI: if out-of-tree modules still use the symbols, switch the
//!    functions to #[export] before deleting the C file so the GPL-only
//!    ksymtab entries survive the deletion.
//!
//! Suggested order: migrate the consumers to a safe Rust API, then delete
//! the C file and the lib/Makefile entry, and finally rename the _rs
//! entry points.
//!
//! # Divergence from C
//!
//! The decision core is a line-by-line mirror of should_fail_ex()
//! (lib/fault-inject.c:125-181). Six deliberate differences:
//!
//! 1. fail_stacktrace() clamps the stack_trace_save() size argument to
//!    MAX_STACK_TRACE_DEPTH: the C body passes depth through and would
//!    write past the 32-slot array if a consumer set stacktrace_depth
//!    above 32 directly (every in-tree write path clamps, so this is
//!    hardening, not a behavior change).
//! 2. A corrupted dname (no NUL inside the 64-byte field) prints as an
//!    empty name instead of reading past the field the way C's %s would.
//! 3. setup_fault_attr_rs() reimplements the kernel vsscanf() semantics
//!    for "%lu,%lu,%d,%d" in safe Rust (lib/vsprintf.c), including its
//!    quirks: no + sign on any conversion, - only on the signed ones,
//!    saturation instead of wraparound on overflow.
//! 4. The pr_notice!/pr_warn! messages carry the kernel crate's
//!    "rust_kernel: " prefix (__LOG_PREFIX), which C's printk() calls do
//!    not print; message bodies are identical.
//! 5. The two hand-built file_operations tables set owner to NULL instead
//!    of THIS_MODULE, because the tables are consts and a const initializer
//!    cannot take the address of the external __this_module; try_module_get()
//!    on a NULL owner is a no-op, and every in-tree consumer of this face
//!    is built-in, so no module refcount is ever taken either way.
//! 6. Non-ASCII bytes inside dname print escaped through the kernel CStr
//!    Display instead of raw like C's %s; every in-tree dname is ASCII.

#[cfg(CONFIG_FAULT_INJECTION_STACKTRACE_FILTER)]
use kernel::ffi::c_uint;
#[cfg(CONFIG_FAULT_INJECTION_DEBUG_FS)]
use kernel::ffi::c_void;
use kernel::ffi::{c_int, c_ulong};

use kernel::str::CStrExt as _;
use kernel::{bindings, pr_notice, pr_warn};

/// MAX_STACK_TRACE_DEPTH of lib/fault-inject.c:85 (#define 32); bindgen
/// does not emit macros, so the value is copied with the source location
/// and the callers keep it in lockstep with the C constant.
#[cfg(CONFIG_FAULT_INJECTION_STACKTRACE_FILTER)]
const MAX_STACK_TRACE_DEPTH: usize = 32;

// The setup string layout "<interval>,<probability>,<space>,<times>"
// (lib/fault-inject.c:47).
//
// The parser below mirrors the kernel vsscanf() semantics for the
// "%lu,%lu,%d,%d" format (lib/vsprintf.c): leading ASCII whitespace is
// skipped before each conversion, the literal commas must match, unsigned
// conversions reject any sign, signed conversions accept '-' but not '+',
// and the value saturates at u64::MAX (simple_strntoull) with the sign
// applied by wrapping negation (simple_strntoll), so an overflowing
// negative value yields 1 exactly like the C scanner. Any failed
// conversion returns None and the caller takes the C error path.
fn setup_parse(str: *mut u8) -> Option<(c_ulong, c_ulong, c_int, c_int)> {
    // SAFETY: str is the NUL-terminated command-line argument the kernel
    // hands to setup_fault_attr().
    let bytes = unsafe { core::ffi::CStr::from_char_ptr(str) }.to_bytes();
    let mut pos = 0;

    // "%lu": unsigned, no sign accepted.
    let interval = parse_field(bytes, &mut pos, false)?;
    if pos >= bytes.len() || bytes[pos] != b',' {
        return None;
    }
    pos += 1;
    // "%lu".
    let probability = parse_field(bytes, &mut pos, false)?;
    if pos >= bytes.len() || bytes[pos] != b',' {
        return None;
    }
    pos += 1;
    // "%d".
    let space = parse_field(bytes, &mut pos, true)?;
    if pos >= bytes.len() || bytes[pos] != b',' {
        return None;
    }
    pos += 1;
    // "%d".
    let times = parse_field(bytes, &mut pos, true)?;

    // The C scanner assigns the long long result into an int for "%d",
    // truncating; the u64 result maps through the same wrapping casts.
    Some((
        interval as c_ulong,
        probability as c_ulong,
        space as i64 as c_int,
        times as i64 as c_int,
    ))
}

fn parse_field(bytes: &[u8], pos: &mut usize, neg_allowed: bool) -> Option<u64> {
    skip_spaces(bytes, pos);
    let neg = if neg_allowed && *pos < bytes.len() && bytes[*pos] == b'-' {
        *pos += 1;
        true
    } else {
        false
    };
    if *pos >= bytes.len() || !bytes[*pos].is_ascii_digit() {
        return None;
    }
    let mut val: u64 = 0;
    while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
        val = val
            .saturating_mul(10)
            .saturating_add(u64::from(bytes[*pos] - b'0'));
        *pos += 1;
    }
    if neg {
        Some(0u64.wrapping_sub(val))
    } else {
        Some(val)
    }
}

fn skip_spaces(bytes: &[u8], pos: &mut usize) {
    // is_ascii_whitespace() misses U+000B (vertical tab), which the kernel
    // isspace() table includes (lib/ctype.c), so the C scanner's
    // skip_spaces() skips it and this mirror must too.
    while *pos < bytes.len() && (bytes[*pos].is_ascii_whitespace() || bytes[*pos] == 0x0B) {
        *pos += 1;
    }
}

/// setup_fault_attr() in the C file (lib/fault-inject.c:38): parse the
/// "<interval>,<probability>,<space>,<times>" setup string into attr.
///
/// Returns 0 on failure because that is what the __setup handlers of the
/// consumers expect, the contract the C comment documents.
///
/// # Safety
///
/// `attr` must point at a live fault_attr the caller owns for the duration
/// of the call, and `str` must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn setup_fault_attr_rs(
    attr: *mut bindings::fault_attr,
    str: *mut u8,
) -> c_int {
    let Some((interval, probability, space, times)) = setup_parse(str) else {
        pr_warn!("FAULT_INJECTION: failed to parse arguments\n");
        return 0;
    };

    // SAFETY: attr points at a live, consumer-owned fault_attr for the
    // duration of the call.
    let attr = unsafe { &mut *attr };
    // SAFETY: helper-owned per-CPU state; seeding is idempotent.
    unsafe { bindings::fault_prandom_init_once() };
    attr.probability = probability;
    attr.interval = interval;
    // SAFETY: times and space are live atomic_t fields of the same
    // attribute.
    unsafe {
        bindings::atomic_set(&mut attr.times, times);
        bindings::atomic_set(&mut attr.space, space);
    }

    1
}

/// The fail: label of should_fail_ex() (lib/fault-inject.c:175): dump the
/// failure when FAULT_NOWARN is not set and consume one times slot.
fn fail_and_consume(attr: &mut bindings::fault_attr, flags: c_int) -> bool {
    if flags & (bindings::FAULT_NOWARN as c_int) == 0 {
        fail_dump(attr);
    }

    // SAFETY: times is a live atomic_t field.
    if unsafe { bindings::atomic_read(&attr.times) } != -1 {
        // SAFETY: mirrors atomic_dec_not_zero() via atomic_add_unless(v, -1,
        // 0) (lib/fault-inject.c:178).
        unsafe { bindings::atomic_add_unless(&mut attr.times, -1, 0) };
    }

    true
}

/// fail_dump() in the C file (lib/fault-inject.c:64): the ratelimited
/// failure notice plus the optional stack dump.
fn fail_dump(attr: &mut bindings::fault_attr) {
    if attr.verbose == 0 {
        return;
    }

    // SAFETY: ratelimit_state is a live field of the consumer-owned
    // attribute. The func argument is the literal the C __ratelimit()
    // macro would pass for fail_dump() (include/linux/ratelimit_types.h:46,
    // __func__); keep it in lockstep with this function's name.
    // ___ratelimit() returns int, which the C macro uses as a truth value.
    if unsafe { bindings::___ratelimit(&mut attr.ratelimit_state, c"fail_dump".as_char_ptr()) } == 0
    {
        return;
    }

    // dname is zero-initialized or written by strscpy(), so it always
    // carries a NUL; the empty fallback only guards against corruption,
    // where C's %s would read past the field.
    let dname = core::ffi::CStr::from_bytes_until_nul(&attr.dname).unwrap_or(c"");
    // SAFETY: space is a live atomic field.
    let space = unsafe { bindings::atomic_read(&attr.space) };
    // SAFETY: times is a live atomic field.
    let times = unsafe { bindings::atomic_read(&attr.times) };
    pr_notice!(
        "FAULT_INJECTION: forcing a failure.\nname {}, interval {}, probability {}, space {}, times {}\n",
        dname,
        attr.interval,
        attr.probability,
        space,
        times
    );

    if attr.verbose > 1 {
        // SAFETY: dump_stack() is safe to call from any context.
        unsafe { bindings::dump_stack() };
    }
}

/// fail_task() in the C file (lib/fault-inject.c:80): the task filter
/// check. The attr parameter exists only to mirror the C signature.
fn fail_task(_attr: &bindings::fault_attr) -> bool {
    // SAFETY: get_current() never returns NULL and the returned task stays
    // valid for the whole call.
    unsafe { bindings::in_task() && bindings::task_make_it_fail(bindings::get_current()) }
}

/// fail_stacktrace() in the C file (lib/fault-inject.c:89): the
/// require/reject range filter over the caller's stack trace.
#[cfg(CONFIG_FAULT_INJECTION_STACKTRACE_FILTER)]
fn fail_stacktrace(attr: &bindings::fault_attr) -> bool {
    let depth = attr.stacktrace_depth as c_int;
    let mut found = attr.require_start == 0 && attr.require_end == c_ulong::MAX;

    if depth == 0 || (found && attr.reject_start == 0 && attr.reject_end == 0) {
        return found;
    }

    let mut entries = [0 as c_ulong; MAX_STACK_TRACE_DEPTH];
    let size = (depth as c_uint).min(MAX_STACK_TRACE_DEPTH as c_uint);
    // SAFETY: entries is writable for the clamped size above. The clamp is
    // the documented divergence: the C body would pass depth through and
    // write past the array for a directly set stacktrace_depth above 32
    // (every in-tree write path clamps to MAX_STACK_TRACE_DEPTH).
    let nr = unsafe { bindings::stack_trace_save(entries.as_mut_ptr(), size, 1) };
    for &entry in entries.iter().take(nr as usize) {
        if attr.reject_start <= entry && entry < attr.reject_end {
            return false;
        }
        if attr.require_start <= entry && entry < attr.require_end {
            found = true;
        }
    }
    found
}

/// fail_stacktrace() with CONFIG_FAULT_INJECTION_STACKTRACE_FILTER
/// disabled: the C inline stub returns true.
#[cfg(not(CONFIG_FAULT_INJECTION_STACKTRACE_FILTER))]
fn fail_stacktrace(_attr: &bindings::fault_attr) -> bool {
    true
}

/// should_fail_ex() in the C file (lib/fault-inject.c:125): the full fail
/// decision. size is the allocation size the consumer asks about, flags
/// carries FAULT_NOWARN.
///
/// # Safety
///
/// `attr` must point at a live fault_attr the caller owns for the duration
/// of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn should_fail_ex_rs(
    attr: *mut bindings::fault_attr,
    size: isize,
    flags: c_int,
) -> bool {
    // SAFETY: attr points at a live, consumer-owned attribute for the
    // duration of the call.
    let attr = unsafe { &mut *attr };

    // SAFETY: in_task() is safe in any context.
    if unsafe { bindings::in_task() } {
        // SAFETY: get_current() never returns NULL.
        let task = unsafe { bindings::get_current() };
        // SAFETY: task is current, valid for the whole call. The helper
        // keeps the C READ_ONCE() load.
        let mut fail_nth = unsafe { bindings::task_fail_nth(task) };
        if fail_nth != 0 {
            if !fail_stacktrace(attr) {
                return false;
            }
            // The C body sets stack_checked = true here, but both following
            // branches return, so the flag is never read on this path; the
            // mirror keeps the same observable behavior without the dead
            // assignment (lib/fault-inject.c:136).
            fail_nth -= 1;
            // SAFETY: writing the current task's own fail_nth slot via the
            // helper's WRITE_ONCE().
            unsafe { bindings::task_set_fail_nth(task, fail_nth) };
            if fail_nth == 0 {
                return fail_and_consume(attr, flags);
            }
            return false;
        }
    }

    // No need to check any other properties if the probability is 0.
    if attr.probability == 0 {
        return false;
    }

    if attr.task_filter && !fail_task(attr) {
        return false;
    }

    // SAFETY: times is a live atomic field.
    if unsafe { bindings::atomic_read(&attr.times) } == 0 {
        return false;
    }

    if !fail_stacktrace(attr) {
        return false;
    }

    // SAFETY: space is a live atomic field.
    let space = unsafe { bindings::atomic_read(&attr.space) };
    if space as isize > size {
        // SAFETY: atomic_sub() takes int; C narrows size the same way
        // (lib/fault-inject.c:154).
        unsafe { bindings::atomic_sub(size as c_int, &mut attr.space) };
        return false;
    }

    if attr.interval > 1 {
        attr.count = attr.count.wrapping_add(1);
        if attr.count % attr.interval != 0 {
            return false;
        }
    }

    // SAFETY: helper-owned per-CPU state, drawable in any context. The C
    // body compares unsigned long against the u32 draw result, so the
    // promotion to c_ulong mirrors the implicit conversion.
    if attr.probability <= unsafe { bindings::fault_prandom_u32_below_100() } as c_ulong {
        return false;
    }

    fail_and_consume(attr, flags)
}

/// should_fail() in the C file (lib/fault-inject.c:183): the flags-free
/// entry point.
///
/// # Safety
///
/// Same contract as `should_fail_ex_rs()`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn should_fail_rs(attr: *mut bindings::fault_attr, size: isize) -> bool {
    // SAFETY: forwards the caller's contract.
    unsafe { should_fail_ex_rs(attr, size, 0) }
}

/// # Safety
///
/// `data` must be the unsigned long the attribute was created for, and
/// `val` the live u64 out slot of simple_attr_read().
#[cfg(CONFIG_FAULT_INJECTION_DEBUG_FS)]
unsafe extern "C" fn fault_debugfs_ul_get(data: *mut c_void, val: *mut u64) -> c_int {
    // SAFETY: see the contract above. The C body assigns the unsigned
    // long into the u64 out slot, so the mirror keeps the same widening.
    unsafe { *val = *(data.cast::<c_ulong>()) as u64 };
    0
}

/// # Safety
///
/// `data` must be the unsigned long the attribute was created for.
#[cfg(CONFIG_FAULT_INJECTION_DEBUG_FS)]
unsafe extern "C" fn fault_debugfs_ul_set(data: *mut c_void, val: u64) -> c_int {
    // SAFETY: see the contract above.
    unsafe { *(data.cast::<c_ulong>()) = val as c_ulong };
    0
}

/// # Safety
///
/// `inode` and `file` must be the live objects of an open call. The
/// get/set pair and the format literal replicate the C
/// DEFINE_SIMPLE_ATTRIBUTE(fops_ul, ..., "%llu\n") template
/// (lib/fault-inject.c:203).
#[cfg(CONFIG_FAULT_INJECTION_DEBUG_FS)]
unsafe extern "C" fn fault_debugfs_ul_open(
    inode: *mut bindings::inode,
    file: *mut bindings::file,
) -> c_int {
    // SAFETY: see the contract above.
    unsafe {
        bindings::simple_attr_open(
            inode,
            file,
            Some(fault_debugfs_ul_get),
            Some(fault_debugfs_ul_set),
            c"%llu\n".as_char_ptr(),
        )
    }
}

// The C side's DEFINE_SIMPLE_ATTRIBUTE(fops_ul, ...) built by hand: bindgen
// cannot expand the macro, and every callback is the stock fs/libfs.c
// simple-attribute helper. A const (not a static) is the tree's pattern for
// hand-built file_operations tables (rust/kernel/debugfs/file_ops.rs): the
// real struct carries an owner pointer, so a static would trip the Sync
// bound. owner stays NULL here, see the module-level divergence note.
#[cfg(CONFIG_FAULT_INJECTION_DEBUG_FS)]
const FOPS_UL: bindings::file_operations = bindings::file_operations {
    owner: core::ptr::null_mut(),
    open: Some(fault_debugfs_ul_open),
    release: Some(bindings::simple_attr_release),
    read: Some(bindings::simple_attr_read),
    write: Some(bindings::simple_attr_write),
    llseek: Some(bindings::generic_file_llseek),
    ..pin_init::zeroed()
};

/// # Safety
///
/// `data` must be the unsigned long the attribute was created for.
#[cfg(all(
    CONFIG_FAULT_INJECTION_DEBUG_FS,
    CONFIG_FAULT_INJECTION_STACKTRACE_FILTER
))]
unsafe extern "C" fn fault_debugfs_stacktrace_depth_set(data: *mut c_void, val: u64) -> c_int {
    // SAFETY: see the contract above. min_t(unsigned long, val,
    // MAX_STACK_TRACE_DEPTH) (lib/fault-inject.c:216).
    unsafe { *(data.cast::<c_ulong>()) = (val as c_ulong).min(MAX_STACK_TRACE_DEPTH as c_ulong) };
    0
}

/// # Safety
///
/// Same contract as `fault_debugfs_ul_open()`; the C template is
/// DEFINE_SIMPLE_ATTRIBUTE(fops_stacktrace_depth, debugfs_ul_get,
/// debugfs_stacktrace_depth_set, "%llu\n") (lib/fault-inject.c:221).
#[cfg(all(
    CONFIG_FAULT_INJECTION_DEBUG_FS,
    CONFIG_FAULT_INJECTION_STACKTRACE_FILTER
))]
unsafe extern "C" fn fault_debugfs_stacktrace_depth_open(
    inode: *mut bindings::inode,
    file: *mut bindings::file,
) -> c_int {
    // SAFETY: see the contract above.
    unsafe {
        bindings::simple_attr_open(
            inode,
            file,
            Some(fault_debugfs_ul_get),
            Some(fault_debugfs_stacktrace_depth_set),
            c"%llu\n".as_char_ptr(),
        )
    }
}

#[cfg(all(
    CONFIG_FAULT_INJECTION_DEBUG_FS,
    CONFIG_FAULT_INJECTION_STACKTRACE_FILTER
))]
const FOPS_STACKTRACE_DEPTH: bindings::file_operations = bindings::file_operations {
    owner: core::ptr::null_mut(),
    open: Some(fault_debugfs_stacktrace_depth_open),
    release: Some(bindings::simple_attr_release),
    read: Some(bindings::simple_attr_read),
    write: Some(bindings::simple_attr_write),
    llseek: Some(bindings::generic_file_llseek),
    ..pin_init::zeroed()
};

/// debugfs_create_ul() in the C file (lib/fault-inject.c:205).
///
/// # Safety
///
/// `name` must be a NUL-terminated string, `parent` NULL or a live dentry,
/// and `value` a live c_ulong the attribute writes to.
#[cfg(CONFIG_FAULT_INJECTION_DEBUG_FS)]
unsafe fn debugfs_create_ul(
    name: *const u8,
    mode: u16,
    parent: *mut bindings::dentry,
    value: *mut c_ulong,
) {
    // SAFETY: caller-provided live value pointer and dentry parent. The
    // C body's debugfs_create_file() is a _Generic macro; bindgen only
    // sees its debugfs_create_file_full() expansion target, so the call
    // goes there directly (aux stays NULL, same as the macro).
    unsafe {
        bindings::debugfs_create_file_full(
            name,
            mode,
            parent,
            value.cast::<c_void>(),
            core::ptr::null(),
            &FOPS_UL,
        );
    }
}

/// # Safety
///
/// Same contract as `debugfs_create_ul()`.
#[cfg(all(
    CONFIG_FAULT_INJECTION_DEBUG_FS,
    CONFIG_FAULT_INJECTION_STACKTRACE_FILTER
))]
unsafe fn debugfs_create_xul(
    name: *const u8,
    mode: u16,
    parent: *mut bindings::dentry,
    value: *mut c_ulong,
) {
    // SAFETY: caller-provided live value pointer and dentry parent. C's
    // debugfs_create_xul() is a static inline dispatching on
    // sizeof(unsigned long) (include/linux/debugfs.h); bindgen cannot see
    // static inlines, so the mirror keeps both arms with the same casts.
    unsafe {
        if core::mem::size_of::<c_ulong>() == 4 {
            bindings::debugfs_create_x32(name, mode, parent, value.cast::<u32>());
        } else {
            bindings::debugfs_create_x64(name, mode, parent, value.cast::<u64>());
        }
    }
}

/// # Safety
///
/// Same contract as `debugfs_create_ul()`.
#[cfg(all(
    CONFIG_FAULT_INJECTION_DEBUG_FS,
    CONFIG_FAULT_INJECTION_STACKTRACE_FILTER
))]
unsafe fn debugfs_create_stacktrace_depth(
    name: *const u8,
    mode: u16,
    parent: *mut bindings::dentry,
    value: *mut c_ulong,
) {
    // SAFETY: caller-provided live value pointer and dentry parent. Same
    // _Generic expansion as debugfs_create_ul().
    unsafe {
        bindings::debugfs_create_file_full(
            name,
            mode,
            parent,
            value.cast::<c_void>(),
            core::ptr::null(),
            &FOPS_STACKTRACE_DEPTH,
        );
    }
}

/// fault_create_debugfs_attr() in the C file (lib/fault-inject.c:233):
/// create the per-attribute debugfs directory with the 8 (12 with the
/// stacktrace filter) configuration files and copy the name into dname.
///
/// # Safety
///
/// `name` must be a NUL-terminated string, `parent` NULL or a live dentry,
/// and `attr` a live fault_attr the caller owns for the duration of the
/// call.
#[cfg(CONFIG_FAULT_INJECTION_DEBUG_FS)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fault_create_debugfs_attr_rs(
    name: *const u8,
    parent: *mut bindings::dentry,
    attr: *mut bindings::fault_attr,
) -> *mut bindings::dentry {
    // SAFETY: name is a NUL-terminated string, parent NULL or a live
    // dentry. debugfs_create_dir() turns a NULL name into an error
    // pointer, which the IS_ERR() check below propagates.
    let dir = unsafe { bindings::debugfs_create_dir(name, parent) };
    // SAFETY: IS_ERR() only inspects the pointer value.
    if unsafe { bindings::IS_ERR(dir.cast::<c_void>()) } {
        return dir;
    }

    // SAFETY: helper-owned per-CPU state; seeding is idempotent.
    unsafe { bindings::fault_prandom_init_once() };

    // SAFETY: attr points at a live, consumer-owned attribute for the
    // duration of the call.
    let attr = unsafe { &mut *attr };
    // S_IFREG | S_IRUSR | S_IWUSR (lib/fault-inject.c:236,
    // include/uapi/linux/stat.h).
    let mode: u16 = 0o100600;
    // SAFETY: dir is a live dentry, and each attr field written below is a
    // live subobject of the attribute for the duration of the call.
    unsafe {
        debugfs_create_ul(
            c"probability".as_char_ptr(),
            mode,
            dir,
            &mut attr.probability,
        );
        debugfs_create_ul(c"interval".as_char_ptr(), mode, dir, &mut attr.interval);
        bindings::debugfs_create_atomic_t(c"times".as_char_ptr(), mode, dir, &mut attr.times);
        bindings::debugfs_create_atomic_t(c"space".as_char_ptr(), mode, dir, &mut attr.space);
        debugfs_create_ul(c"verbose".as_char_ptr(), mode, dir, &mut attr.verbose);
        // The C body passes the int field's address where the API wants
        // u32 * (lib/fault-inject.c:250), relying on the implicit pointer
        // conversion; the mirror makes the same representation change
        // explicit.
        bindings::debugfs_create_u32(
            c"verbose_ratelimit_interval_ms".as_char_ptr(),
            mode,
            dir,
            core::ptr::from_mut(&mut attr.ratelimit_state.interval).cast::<u32>(),
        );
        bindings::debugfs_create_u32(
            c"verbose_ratelimit_burst".as_char_ptr(),
            mode,
            dir,
            core::ptr::from_mut(&mut attr.ratelimit_state.burst).cast::<u32>(),
        );
        bindings::debugfs_create_bool(
            c"task-filter".as_char_ptr(),
            mode,
            dir,
            &mut attr.task_filter,
        );
    }
    #[cfg(CONFIG_FAULT_INJECTION_STACKTRACE_FILTER)]
    // SAFETY: same contract as the block above.
    unsafe {
        debugfs_create_stacktrace_depth(
            c"stacktrace-depth".as_char_ptr(),
            mode,
            dir,
            &mut attr.stacktrace_depth,
        );
        debugfs_create_xul(
            c"require-start".as_char_ptr(),
            mode,
            dir,
            &mut attr.require_start,
        );
        debugfs_create_xul(
            c"require-end".as_char_ptr(),
            mode,
            dir,
            &mut attr.require_end,
        );
        debugfs_create_xul(
            c"reject-start".as_char_ptr(),
            mode,
            dir,
            &mut attr.reject_start,
        );
        debugfs_create_xul(c"reject-end".as_char_ptr(), mode, dir, &mut attr.reject_end);
    }

    // SAFETY: attr is writable and name NUL-terminated; the helper computes
    // the real dname offset in C and applies the strscpy() contract
    // (lib/fault-inject.c:265).
    if unsafe { bindings::fault_attr_dname_strscpy(attr, name) }
        == -(kernel::error::code::E2BIG.to_errno())
    {
        let dname = core::ffi::CStr::from_bytes_until_nul(&attr.dname).unwrap_or(c"");
        // SAFETY: name is a valid C string (strscpy just read it).
        let name_str = unsafe { core::ffi::CStr::from_char_ptr(name) };
        pr_warn!(
            "FAULT_INJECTION: name '{}' truncated to '{}'\n",
            name_str,
            dname
        );
    }

    dir
}

/// fault_config_init() in the C file (lib/fault-inject.c:457): configfs
/// registration. The attribute table stays C-side (see the module docs);
/// this facade only forwards to the helper and exists so every shell
/// forwarder has the same _rs shape.
///
/// # Safety
///
/// `config` must point at the consumer-embedded fault_config and `name` be
/// a NUL-terminated string for the duration of the call.
#[cfg(CONFIG_FAULT_INJECTION_CONFIGFS)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fault_config_init_rs(
    config: *mut bindings::fault_config,
    name: *const u8,
) {
    // SAFETY: config is the consumer-embedded fault_config, name a
    // NUL-terminated string; the helper owns the registration.
    unsafe {
        bindings::fault_config_init_impl(config, name);
    }
}
