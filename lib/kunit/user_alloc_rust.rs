// SPDX-License-Identifier: GPL-2.0

//! Rust half of the KUnit userspace memory allocation resource manager
//! (`lib/kunit/user_alloc.c`). The exported C symbols `kunit_attach_mm()` and
//! `kunit_vm_mmap()` live in that file as thin forwarders, so this file only
//! provides the `_rs` entry points they call when `CONFIG_RUST` is enabled.

use core::ffi::{c_int, c_void};

use kernel::alloc::flags::GFP_KERNEL;
use kernel::alloc::KBox;
use kernel::bindings;
use kernel::error::code::{EINVAL, ENOMEM};

/// `struct kunit_vm_mmap_resource` of `lib/kunit/user_alloc.c`: the mapped
/// address and its size. Only stored and read back as plain data, never
/// dereferenced further on this side.
#[repr(C)]
struct KUnitVmMmapResource {
    addr: usize,
    size: usize,
}

/// `struct kunit_vm_mmap_params` of `lib/kunit/user_alloc.c`: the seven
/// `vm_mmap()` arguments handed over by `kunit_vm_mmap()`.
#[repr(C)]
struct KUnitVmMmapParams {
    file: *mut bindings::file,
    addr: usize,
    len: usize,
    prot: usize,
    flag: usize,
    offset: usize,
}

/// `kunit_attach_mm()` of `lib/kunit/user_alloc.c`.
///
/// Creates and attaches a new mm when the current task does not have one
/// yet: `mm_alloc()`, set the task size, pick the mmap layout with the
/// stack rlimit, then `kthread_use_mm()`. The mm is cleaned up when the
/// process dies, exactly like the C implementation.
///
/// `mm->task_size = TASK_SIZE` goes through `bindings::kunit_set_task_size()`
/// (`rust_helper_kunit_set_task_size()` in `rust/helpers/kunit.c`) because
/// `TASK_SIZE` is an architecture macro that bindgen cannot evaluate.
///
/// # Safety
///
/// Callable from any context, like the C function; no argument handling.
#[unsafe(export_name = "kunit_attach_mm_rs")]
pub unsafe extern "C" fn kunit_attach_mm() -> c_int {
    // SAFETY: get_current() returns the live current task, which stays valid
    // for the whole call; the C implementation reads the same fields.
    let current = unsafe { bindings::get_current() };

    // SAFETY: `current` is non-NULL (see above).
    if !unsafe { (*current).mm }.is_null() {
        return 0;
    }

    // C: `if (!IS_ENABLED(CONFIG_MMU)) return -EINVAL;`, constant-folded
    // the same way here.
    if !cfg!(CONFIG_MMU = "y") {
        return EINVAL.to_errno();
    }

    // SAFETY: matches the C call sequence; mm_alloc() returns a refcounted
    // mm_struct or NULL.
    let mm = unsafe { bindings::mm_alloc() };
    if mm.is_null() {
        return ENOMEM.to_errno();
    }

    // SAFETY: `mm` is the valid mm_struct mm_alloc() just returned, and
    // `current->signal` is live for the whole lifetime of the task. The
    // pointer into `rlim` is handed to arch_pick_mmap_layout(), which only
    // reads rlim_cur/rlim_max from it, the same as on the C side.
    unsafe {
        bindings::kunit_set_task_size(mm);
        // On !CONFIG_MMU the C side calls the no-op static inline
        // (include/linux/sched/mm.h:211), which bindgen does not generate,
        // so gate the call instead; it is unreachable at runtime on !MMU
        // builds because the early return above already fired.
        #[cfg(CONFIG_MMU = "y")]
        {
            let rlim_stack = &raw const (*(*current).signal).rlim[bindings::RLIMIT_STACK as usize];
            bindings::arch_pick_mmap_layout(mm, rlim_stack as *const bindings::rlimit);
        }
        bindings::kthread_use_mm(mm);
    }

    0
}

/// `kunit_vm_mmap_init()` of `lib/kunit/user_alloc.c`.
unsafe extern "C" fn kunit_vm_mmap_init(
    res: *mut bindings::kunit_resource,
    context: *mut c_void,
) -> c_int {
    // SAFETY: `context` points at the KUnitVmMmapParams that kunit_vm_mmap()
    // handed over; KUnit calls the init callback exactly once with that
    // pointer, and it stays valid for the whole call.
    let params = unsafe { &*(context as *const KUnitVmMmapParams) };

    // SAFETY: same contract as the exported entry point.
    let ret = unsafe { kunit_attach_mm() };
    if ret != 0 {
        return ret;
    }

    // C: `vres.size = p->len; vres.addr = vm_mmap(...);`
    let mut vres = KUnitVmMmapResource {
        addr: 0,
        size: params.len,
    };
    // SAFETY: `params` and the file pointer follow the same contract as the
    // C side; vm_mmap() returns 0 on failure.
    vres.addr = unsafe {
        bindings::vm_mmap(
            params.file,
            params.addr,
            params.len,
            params.prot,
            params.flag,
            params.offset,
        )
    };
    if vres.addr == 0 {
        return ENOMEM.to_errno();
    }

    // C: `res->data = kmemdup(&vres, sizeof(vres), GFP_KERNEL);`, a plain
    // kmalloc plus copy; the free callback releases it with kfree(). The
    // addr/size locals below keep the munmap-on-failure path readable after
    // the move into the allocation.
    let mapped_addr = vres.addr;
    let mapped_size = vres.size;
    let copy = match KBox::new(vres, GFP_KERNEL) {
        Ok(copy) => copy,
        Err(_) => {
            // SAFETY: the mapping was just created with the same values.
            unsafe { bindings::vm_munmap(mapped_addr, mapped_size) };
            return ENOMEM.to_errno();
        }
    };
    // SAFETY: `res` is the kunit_resource KUnit created for this callback;
    // storing the heap pointer in `data` matches the C side.
    unsafe { (*res).data = KBox::into_raw(copy).cast::<c_void>() };

    0
}

/// `kunit_vm_mmap_free()` of `lib/kunit/user_alloc.c`.
///
/// Runs from the test monitoring process after the test mm is already torn
/// down, so only the heap copy is released, not the mapping itself.
unsafe extern "C" fn kunit_vm_mmap_free(res: *mut bindings::kunit_resource) {
    // SAFETY: KUnit passes the resource whose `data` field was set by
    // kunit_vm_mmap_init() above.
    let vres = unsafe { (*res).data as *mut KUnitVmMmapResource };
    // SAFETY: `vres` is the pointer kunit_vm_mmap_init() obtained from
    // KBox::into_raw(); the C side frees it with kfree().
    unsafe { bindings::kfree(vres as *const c_void) };
    // SAFETY: same as the first access; C sets `res->data = NULL` here.
    unsafe { (*res).data = core::ptr::null_mut() };
}

/// Replica of the `kunit_alloc_resource()` static inline in
/// `include/kunit/resource.h` (bindgen does not generate inline functions):
/// zeroed kunit_resource allocation, `should_kfree = true`, add through
/// `__kunit_add_resource()`, then return `res->data`. On add failure the
/// resource is leaked exactly like the C inline, which also returns NULL
/// without freeing it.
///
/// # Safety
///
/// `test`, `init`, `free` and `context` obey the same contract as the
/// C inline; `init` receives `res` and `context` and writes `res->data`.
unsafe fn alloc_resource(
    test: *mut bindings::kunit,
    init: bindings::kunit_resource_init_t,
    free: bindings::kunit_resource_free_t,
    internal_gfp: kernel::alloc::Flags,
    context: *mut c_void,
) -> *mut c_void {
    // C: `res = kzalloc_obj(*res, internal_gfp);`, a zeroed allocation of
    // sizeof(struct kunit_resource) bytes.
    let res = match KBox::new(bindings::kunit_resource::default(), internal_gfp) {
        Ok(res) => res,
        Err(_) => return core::ptr::null_mut(),
    };
    let res = KBox::into_raw(res);

    // SAFETY: `res` points at the allocation above.
    unsafe { (*res).should_kfree = true };

    // SAFETY: same contract as the C inline.
    if unsafe { bindings::__kunit_add_resource(test, init, free, res, context) } == 0 {
        // SAFETY: `res->data` was written by `init`, which returned 0.
        unsafe { (*res).data }
    } else {
        core::ptr::null_mut()
    }
}

/// `kunit_vm_mmap()` of `lib/kunit/user_alloc.c`.
///
/// Maps `len` bytes for the KUnit test using vm_mmap() and tracks the
/// mapping as a KUnit resource. Returns the mapped address or 0 on failure.
///
/// # Safety
///
/// `test` must be the KUnit test context the mapping is attached to;
/// `file` and the numeric arguments follow the vm_mmap() contract.
#[unsafe(export_name = "kunit_vm_mmap_rs")]
pub unsafe extern "C" fn kunit_vm_mmap(
    test: *mut bindings::kunit,
    file: *mut bindings::file,
    addr: usize,
    len: usize,
    prot: usize,
    flag: usize,
    offset: usize,
) -> usize {
    let mut params = KUnitVmMmapParams {
        file,
        addr,
        len,
        prot,
        flag,
        offset,
    };

    // SAFETY: the KUnit contract; `params` lives for the whole call, which
    // runs the init callback synchronously.
    let vres = unsafe {
        alloc_resource(
            test,
            Some(kunit_vm_mmap_init),
            Some(kunit_vm_mmap_free),
            GFP_KERNEL,
            &raw mut params as *mut c_void,
        )
    } as *mut KUnitVmMmapResource;

    if vres.is_null() {
        return 0;
    }

    // SAFETY: alloc_resource() returned res->data, i.e. the heap copy of the
    // KUnitVmMmapResource written by kunit_vm_mmap_init().
    unsafe { (*vres).addr }
}
