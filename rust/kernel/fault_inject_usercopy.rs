// SPDX-License-Identifier: GPL-2.0

//! Fault injection for usercopy accesses.
//!
//! Counterpart of C's `should_fail_usercopy()` plus its configuration
//! surfaces from `lib/fault-inject-usercopy.c`, declared in
//! `include/linux/fault-inject-usercopy.h`. The in-tree consumers are the
//! five `should_fail_usercopy()` sites in `include/linux/uaccess.h` and
//! `lib/iov_iter.c` (three sites) and `lib/strncpy_from_user.c:118`; they
//! call through the C ABI, so they keep working
//! unchanged through the C shell.
//!
//! # Why the C file keeps the fallback
//!
//! `should_fail_usercopy` is `EXPORT_SYMBOL_GPL`
//! (`lib/fault-inject-usercopy.c`), which is what `rust/exports.c` emits,
//! so Rust could carry the export on its own. What Rust cannot carry is the
//! `CONFIG_RUST=n` build: `uaccess.h` is not gated on `RUST`, so a kernel
//! without Rust support still needs the C implementation.
//! `lib/fault-inject-usercopy.c` therefore keeps the C ABI and the original
//! implementation under `#ifndef CONFIG_RUST`, the two-state shape the other
//! merged lib units use. This is the A2 shape of the project's lib harvest
//! candidates scheme (its section 1), not the permanent C ABI of
//! `lib/sort.c` (whose exports are non-GPL and force a permanent C-side
//! implementation): the only usercopy export is GPL-only, so the end state is
//! whole-file deletion once the consumers are migrated.
//!
//! The attribute instance itself also stays C-side, in
//! `rust/helpers/fault_inject_usercopy.c`: `FAULT_ATTR_INITIALIZER`
//! expands `ATOMIC_INIT()` and `RATELIMIT_STATE_INIT_DISABLED`, nested
//! initializers bindgen cannot express, so the storage and its compile-time
//! defaults are the one piece this module does not own. All helpers return
//! the instance as `void *` so no `struct fault_attr` layout enters the
//! bindings at all.
//!
//! # Removal path
//!
//! The C implementation can be deleted once the consumers no longer
//! reference it in the `CONFIG_RUST=n` configuration. Each criterion is
//! rerunnable on the tree:
//!
//! 1. No call sites left: `git grep -nwF -e should_fail_usercopy -- '*.c'
//!    '*.h'` must show only `include/linux/fault-inject-usercopy.h`,
//!    `lib/fault-inject-usercopy.c` and pure comment or doc mentions.
//!    Current: 9 call sites in 3 files
//!    (`include/linux/uaccess.h` five inline sites,
//!    `lib/iov_iter.c` three sites, `lib/strncpy_from_user.c:118`).
//! 2. The object is no longer built: `git grep -n
//!    'fault-inject-usercopy.o' -- lib/Makefile` must print nothing
//!    (currently line 190 of the `obj-$(CONFIG_FAULT_INJECTION_USERCOPY)`
//!    assignment).
//! 3. The declaration is gone: `git grep -nw 'should_fail_usercopy' --
//!    '*.h'` must print nothing.
//! 4. The transitional `_rs` name is gone:
//!    `git grep -n 'should_fail_usercopy_rs' -- rust/ lib/` must print
//!    nothing, and the transition-symbol registry entry is removed.
//! 5. Module ABI: if out-of-tree modules still use the symbol, switch the
//!    function to `#[export]` before deleting the C file so the
//!    GPL-only export in ksymtab survives the deletion.
//!
//! Suggested order: migrate the nine call sites in `uaccess.h`,
//! `iov_iter.c` and `strncpy_from_user.c` to a safe Rust API, then delete the C file and the
//! `lib/Makefile` entry, and finally rename the `_rs` entry point.
//!
//! # Divergence from C
//!
//! The three C pieces register themselves with the same mechanisms, just
//! emitted from Rust: the `__setup("fail_usercopy=", ...)` entry becomes
//! a `global_asm!` pair (the `__setup_str` argument string in
//! `.init.rodata` and the `obs_kernel_param` bytes in `.init.setup`,
//! the exact C `__setup` shape with local labels), the `late_initcall`
//! becomes the `.initcall7.init` entry below, and the query keeps the
//! `should_fail(attr, 1)` call with the same hardcoded `size = 1`. The
//! attribute instance is reached through the `fail_usercopy_attr()`
//! helper instead of a file-local C static.
//! Both init functions keep their `#[no_mangle]` names for the
//! `global_asm!` entries below, so both names are added to the
//! `rust_exports` denylist in `rust/Makefile` (the `__memcat_p_rs`
//! mechanism): they are internal registration helpers, never module
//! consumer symbols, and exporting an `.init.text` function would draw
//! the modpost `EXPORT_SYMBOL used for init symbol` warning. A Rust
//! `static` cannot express the `__setup` entry without `#[used]`,
//! and every `#[used]` variant emits an externally linked symbol whose
//! hash-mangled name the exact-match denylist cannot catch, hence the
//! assembly shape (the local asm labels never enter `rust_exports`).
//! With `CONFIG_RUST=y` every `should_fail_usercopy()` call gains one
//! extra call hop: the C shell forwards to `should_fail_usercopy_rs()`,
//! which then calls `should_fail()` through the helper, the same cost the
//! other A2 lib units accept.

use core::ffi::{c_char, c_int};

use kernel::bindings;

/// `setup_fail_usercopy()` in the C file: hand one `fail_usercopy=`
/// argument to `setup_fault_attr()`.
///
/// Lives in `.init.text` like the C `__init` function, since it runs at
/// most once per boot from the `.init.setup` walk. `#[no_mangle]`
/// because the `global_asm!` entry below references it by its unmangled
/// name; the name is denylisted in `rust_exports` since it is never a
/// module consumer symbol.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".init.text")]
extern "C" fn setup_fail_usercopy(str: *mut c_char) -> c_int {
    // SAFETY: `str` points at the NUL-terminated command-line argument the
    // kernel hands to every `__setup` handler. `fail_usercopy_attr()`
    // returns the helper-owned attribute instance, which is initialized with
    // `FAULT_ATTR_INITIALIZER` defaults and stays valid for the whole
    // kernel lifetime. `setup_fault_attr()` only reads `str` and writes
    // `attr` fields.
    unsafe { bindings::setup_fault_attr(bindings::fail_usercopy_attr(), str.cast::<u8>()) }
}

// The C side's `__setup("fail_usercopy=", setup_fail_usercopy)` entry.
//
// `__setup()` is a plain section entry with absolute pointers on every
// architecture (no PREL32 variant), so the argument string and the
// `struct obs_kernel_param` bytes are emitted together here, exactly
// like the C `__setup`/`__setup_str` pair: local labels in
// `.init.rodata` and `.init.setup`, kept alive by `KEEP()` in the
// linker script. `obsolete_checksetup()` walks the section as an array
// of 24-byte entries aligned to 8, which is what the two `.quad`s and
// the two `.long`s below lay out (`str` at 0, `setup_func` at 8,
// `early` at 16). No Rust symbol is involved, so `rust_exports` has
// nothing to pick up here.
core::arch::global_asm!(
    r#".pushsection .init.rodata, "a"
__setup_str_setup_fail_usercopy:
    .string "fail_usercopy="
    .popsection

    .pushsection .init.setup, "a"
    .align 8
__setup_setup_fail_usercopy:
    .quad __setup_str_setup_fail_usercopy
    .quad setup_fail_usercopy
    .long 0
    .long 0
    .popsection
"#
);

/// `fail_usercopy_debugfs()` in the C file: create the
/// `/sys/kernel/debug/fail_usercopy` directory and return its
/// `PTR_ERR_OR_ZERO()`.
///
/// `#[no_mangle]` because the PREL32 branch below references it from
/// `global_asm!` by its unmangled name, and `.init.text` because it runs
/// once from the level-7 initcall, like the C `__init` function.
#[cfg(CONFIG_FAULT_INJECTION_DEBUG_FS)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".init.text")]
extern "C" fn fail_usercopy_debugfs_init() -> c_int {
    // SAFETY: `name` is a NUL-terminated static string, the attribute
    // pointer comes from `fail_usercopy_attr()`, and `fault_create_debugfs_attr()`
    // only reads them while creating the debugfs directory.
    let dir = unsafe {
        bindings::fault_create_debugfs_attr(
            c"fail_usercopy".as_ptr().cast::<u8>(),
            bindings::fail_usercopy_attr(),
        )
    };

    // `PTR_ERR_OR_ZERO()`: error pointers map to their error code,
    // everything else to zero.
    if unsafe { bindings::IS_ERR(dir) } {
        (unsafe { bindings::PTR_ERR(dir) }) as c_int
    } else {
        0
    }
}

// The C side uses `late_initcall()`, which puts its entry in
// `.initcall7.init` (`__define_initcall(fn, 7)`). Emit that same section
// from Rust so the level does not drift. On architectures with PC-relative
// initcall entries the entry is a 32-bit self-relative offset, which is also
// how `module!` emits its built-in level-6 initializer.
#[cfg(CONFIG_FAULT_INJECTION_DEBUG_FS)]
#[cfg(not(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS))]
#[used(compiler)]
#[unsafe(link_section = ".initcall7.init")]
static FAIL_USERCOPY_DEBUGFS_INITCALL: extern "C" fn() -> c_int = fail_usercopy_debugfs_init;

#[cfg(CONFIG_FAULT_INJECTION_DEBUG_FS)]
#[cfg(CONFIG_HAVE_ARCH_PREL32_RELOCATIONS)]
core::arch::global_asm!(
    r#".section ".initcall7.init", "a"
fail_usercopy_debugfs_initcall:
    .long fail_usercopy_debugfs_init - .
    .previous
"#
);

/// `should_fail_usercopy()` in the C file: the per-access fail decision.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn should_fail_usercopy_rs() -> bool {
    // SAFETY: `fail_usercopy_attr()` returns the helper-owned instance,
    // initialized with `FAULT_ATTR_INITIALIZER` defaults and valid for the
    // whole kernel lifetime. `should_fail()` only reads it. The size
    // argument is the hardcoded `1` of the C body.
    unsafe { bindings::should_fail(bindings::fail_usercopy_attr(), 1) }
}
