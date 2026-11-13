// SPDX-License-Identifier: GPL-2.0

//! `/proc/sys/vm/drop_caches`.
//!
//! This is the `CONFIG_RUST=y` implementation of the unit in
//! `fs/drop_caches.c`. In that configuration the C file is built empty, so the
//! table below is the only registration of `drop_caches`.

use core::ffi::{c_int, c_void};

use kernel::bindings;
use kernel::c_str;
use kernel::str::as_char_ptr_in_const_context;

/// Template for the single `struct ctl_table` entry.
///
/// The C table leaves `.poll` and the remaining fields zero; `int_sysctl()`
/// fills in the seven fields the C table sets.
const EMPTY_CTL_TABLE: bindings::ctl_table = bindings::ctl_table {
    procname: core::ptr::null(),
    data: core::ptr::null_mut(),
    maxlen: 0,
    mode: 0,
    proc_handler: None,
    poll: core::ptr::null_mut(),
    extra1: core::ptr::null_mut(),
    extra2: core::ptr::null_mut(),
};

/// `sysctl_drop_caches` in the C file: the integer `proc_dointvec_minmax()`
/// reads and writes through `ctl_table::data`.
static mut SYSCTL_DROP_CACHES: c_int = 0;

/// `static int stfu` in the C handler: once a write carries bit 2, later
/// writes stop logging. The C side keeps it inside the function; the storage
/// class is the same.
static mut STFU: c_int = 0;

/// The single entry registered below `/proc/sys/vm`.
///
/// `static mut` because the entry is written once by
/// `init_vm_drop_caches_sysctls()`; the registration keeps the pointer for the
/// lifetime of the kernel, so the storage has to live just as long.
static mut DROP_CACHES_TABLE: [bindings::ctl_table; 1] = [EMPTY_CTL_TABLE];

/// Stack buffer for the one log line.
///
/// The C side lets `pr_info()` format `%s (%d): drop_caches: %d`. The Rust
/// print macros always prepend `"<module>: "` and cannot express `%s`/`%d`,
/// so the line is assembled here byte for byte and handed to a helper that
/// only calls `pr_info("%s", ...)`. That keeps the dmesg line identical to the
/// C one, which is what tools and the two-cell check look at.
struct LineBuffer<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> LineBuffer<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    /// Appends `bytes`, dropping whatever does not fit.
    fn push_bytes(&mut self, bytes: &[u8]) {
        let room = N - 1 - self.len;
        let len = core::cmp::min(room, bytes.len());

        self.buf[self.len..self.len + len].copy_from_slice(&bytes[..len]);
        self.len += len;
    }

    /// Appends a NUL-terminated C string, without the NUL.
    fn push_cstr(&mut self, s: *const u8) {
        let mut i = 0;

        while i < N - 1 {
            // SAFETY: the caller passes `task->comm`, a NUL-terminated array of
            // `TASK_COMM_LEN` bytes; the loop stops at the first NUL or when
            // the destination is full, and `i` stays below `N - 1`.
            let byte = unsafe { *s.add(i) };
            if byte == 0 {
                break;
            }
            self.push_bytes(&[byte as u8]);
            i += 1;
        }
    }

    /// The NUL-terminated line.
    fn as_ptr(&self) -> *const u8 {
        self.buf.as_ptr().cast()
    }
}

impl<const N: usize> core::fmt::Write for LineBuffer<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if s.len() > N - 1 - self.len {
            return Err(core::fmt::Error);
        }
        self.push_bytes(s.as_bytes());
        Ok(())
    }
}

/// `drop_pagecache_sb()`: drops the page cache of one superblock.
///
/// `list_for_each_entry()` is spelled out with raw pointers because the C list
/// is behind `super_block::s_inodes` and `inode::i_sb_list`; the lock and
/// refcount sequence is the same as the C loop, including keeping the current
/// inode referenced until the next iteration's `iput()`.
#[no_mangle]
unsafe extern "C" fn drop_pagecache_sb(sb: *mut bindings::super_block, _unused: *mut c_void) {
    // SAFETY: the sysctl handler passes the `super_block` it got from
    // `iterate_supers()`, which holds the superblock lock and a reference.
    unsafe {
        let head = &raw mut (*sb).s_inodes;
        let mut toput: *mut bindings::inode = core::ptr::null_mut();

        bindings::spin_lock(&raw mut (*sb).s_inode_list_lock);
        let mut pos = (*head).next;
        while pos != head {
            // SAFETY: `pos` is `&inode->i_sb_list` for a live inode on the
            // list; subtracting the field offset yields the inode.
            let inode = (pos as *mut u8)
                .sub(core::mem::offset_of!(bindings::inode, i_sb_list))
                .cast::<bindings::inode>();

            bindings::spin_lock(&raw mut (*inode).i_lock);
            // SAFETY: `i_lock` is held, which is what `inode_state_read()`
            // asserts.
            let state = bindings::inode_state_read(inode);
            let unusual = state
                & (bindings::inode_state_flags_enum_I_FREEING
                    | bindings::inode_state_flags_enum_I_WILL_FREE
                    | bindings::inode_state_flags_enum_I_NEW)
                != 0;
            // SAFETY: `i_mapping` always points at the embedded
            // `inode::i_data`; `need_resched()` only reads the current task.
            let skip = unusual
                || (bindings::mapping_empty((*inode).i_mapping) && !bindings::need_resched());

            if skip {
                bindings::spin_unlock(&raw mut (*inode).i_lock);
                pos = (*pos).next;
                continue;
            }

            // SAFETY: `i_lock` is held, as `__iget()` asserts.
            bindings::__iget(inode);
            bindings::spin_unlock(&raw mut (*inode).i_lock);
            bindings::spin_unlock(&raw mut (*sb).s_inode_list_lock);

            // SAFETY: the inode is pinned by the reference taken above, and
            // `i_mapping` is the embedded `i_data`. `-1` is "to the end".
            bindings::invalidate_mapping_pages((*inode).i_mapping, 0, usize::MAX);

            // SAFETY: `toput` is either NULL or the inode referenced in the
            // previous iteration; the reference is dropped here.
            bindings::iput(toput);
            toput = inode;

            bindings::cond_resched();
            bindings::spin_lock(&raw mut (*sb).s_inode_list_lock);
            // SAFETY: the inode is still referenced, so its list node is valid.
            pos = (*pos).next;
        }
        bindings::spin_unlock(&raw mut (*sb).s_inode_list_lock);
        // SAFETY: as above; the last inode's reference is dropped here.
        bindings::iput(toput);
    }
}

/// Emits the same line the C handler emits with `pr_info()`.
fn log_drop_caches(value: c_int) {
    let mut line = LineBuffer::<96>::new();

    // SAFETY: the handler runs in process context on the sysctl write path, so
    // `current` is valid; `comm` is NUL-terminated.
    unsafe {
        let task = bindings::get_current();

        line.push_cstr(bindings::task_comm(task));
        let _ = core::fmt::Write::write_fmt(
            &mut line,
            format_args!(
                " ({}): drop_caches: {}\n",
                bindings::task_pid_nr(task),
                value
            ),
        );
        bindings::pr_info_str(line.as_ptr());
    }
}

/// `drop_caches_sysctl_handler()`: the `proc_handler` of the entry.
#[no_mangle]
unsafe extern "C" fn drop_caches_sysctl_handler(
    table: *const bindings::ctl_table,
    write: c_int,
    buffer: *mut c_void,
    length: *mut usize,
    ppos: *mut bindings::loff_t,
) -> c_int {
    // SAFETY: the sysctl core hands every proc_handler these pointers;
    // `table->data` points at `SYSCTL_DROP_CACHES`.
    unsafe {
        let ret = bindings::proc_dointvec_minmax(table, write, buffer, length, ppos);

        if ret != 0 {
            return ret;
        }

        if write != 0 {
            let value = SYSCTL_DROP_CACHES;

            if value & 1 != 0 {
                bindings::lru_add_drain_all();
                bindings::iterate_supers(Some(drop_pagecache_sb), core::ptr::null_mut());
                bindings::count_vm_event(bindings::vm_event_item_DROP_PAGECACHE);
            }
            if value & 2 != 0 {
                bindings::drop_slab();
                bindings::count_vm_event(bindings::vm_event_item_DROP_SLAB);
            }
            if STFU == 0 {
                log_drop_caches(value);
            }
            STFU |= value & 4;
        }
    }

    0
}

/// Registers the entry; the same body as the C `init_vm_drop_caches_sysctls()`.
///
/// Lives in `.init.text` like a C `__init` function, since it runs once from
/// the initcall below.
#[no_mangle]
#[link_section = ".init.text"]
extern "C" fn init_vm_drop_caches_sysctls() -> c_int {
    // SAFETY: this is the only writer of `DROP_CACHES_TABLE`, and the initcall
    // below runs it once, before anything can open `/proc/sys/vm`. The table
    // lives in static storage, so the pointer is valid after boot as well.
    unsafe {
        let table = &raw mut DROP_CACHES_TABLE as *mut bindings::ctl_table;

        table.write(bindings::ctl_table {
            procname: as_char_ptr_in_const_context(c_str!("drop_caches")),
            data: (&raw mut SYSCTL_DROP_CACHES).cast::<c_void>(),
            maxlen: core::mem::size_of::<c_int>() as c_int,
            mode: 0o200,
            proc_handler: Some(drop_caches_sysctl_handler),
            // SAFETY: the helpers only return the addresses of C constants,
            // that is, `&sysctl_vals[1]` and `&sysctl_vals[4]`.
            extra1: bindings::sysctl_one(),
            extra2: bindings::sysctl_four(),
            ..EMPTY_CTL_TABLE
        });

        bindings::__register_sysctl_init(
            as_char_ptr_in_const_context(c_str!("vm")),
            table.cast::<bindings::ctl_table>(),
            as_char_ptr_in_const_context(c_str!("drop_caches_table")),
            1,
        );
    }

    0
}

// The C side uses `fs_initcall()`, which puts its entry in `.initcall5.init`
// (`__define_initcall(fn, 5)`). Emit that same section from Rust so the level
// does not drift. On architectures with PC-relative initcall entries the entry
// is a 32-bit self-relative offset, which is also how `module!` emits its
// built-in level-6 initializer.
#[cfg(not(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS))]
#[used(compiler)]
#[link_section = ".initcall5.init"]
static __INITCALL_INIT_VM_DROP_CACHES_SYSCTLS: extern "C" fn() -> c_int =
    init_vm_drop_caches_sysctls;

#[cfg(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS)]
core::arch::global_asm!(
    r#".section ".initcall5.init", "a"
__initcall_init_vm_drop_caches_sysctls5:
    .long init_vm_drop_caches_sysctls - .
    .previous
"#
);
