// SPDX-License-Identifier: GPL-2.0

//! Rust implementation of the percpu reference counter, the C ABI facade for
//! 'lib/percpu-refcount.c'.
//!
//! 'lib/percpu-refcount.c' cannot call the Rust API directly: it goes through
//! these 'extern "C"' symbols, and it keeps doing so, because the C file carries
//! the 'EXPORT_SYMBOL_GPL()'s.  With 'CONFIG_RUST=n' the original C
//! implementation in 'lib/percpu-refcount.c' is used instead, so a kernel
//! without Rust support still links.
//!
//! The nine entry points mirror 'percpu_ref_init()', 'percpu_ref_exit()',
//! 'percpu_ref_switch_to_atomic()', 'percpu_ref_switch_to_atomic_sync()',
//! 'percpu_ref_switch_to_percpu()', 'percpu_ref_kill_and_confirm()',
//! 'percpu_ref_is_zero()', 'percpu_ref_reinit()' and
//! 'percpu_ref_resurrect()'.  The header static inlines
//! ('percpu_ref_get_many()', 'percpu_ref_put_many()',
//! 'percpu_ref_tryget_live()', 'percpu_ref_is_dying()',
//! '__ref_is_percpu()') stay in C in both states: they keep operating on the
//! shared 'struct percpu_ref' layout the consumers own, so the two sides
//! cannot disagree.  The Rust side reimplements the get/put inline bodies for
//! the two places the C implementation calls them internally
//! ('__percpu_ref_switch_to_atomic()', 'percpu_ref_kill_and_confirm()',
//! 'percpu_ref_resurrect()', the RCU callbacks).
//!
//! The switch spinlock, the switch waitqueue and the counters live in the
//! bindgen 'struct percpu_ref' / 'struct percpu_ref_data' layouts
//! ('include/linux/percpu-refcount.h'), exactly as the C side sees them.  The
//! global 'percpu_ref_switch_lock' and 'percpu_ref_switch_waitq' stay in
//! 'lib/percpu-refcount.c' in both states and are reached through the
//! 'percpu_ref_switch_lock_ptr()' / 'percpu_ref_switch_waitq_ptr()'
//! accessors, the same shape 'lib/reed_solomon/reed_solomon.c' uses for its
//! codec lock.
//!
//! # Warning behavior
//!
//! The C implementation uses 'WARN_ONCE()' and 'WARN_ON_ONCE()', which emit a
//! full WARN header with a stack trace, taint the kernel and honor
//! panic_on_warn.  The Rust implementation uses 'pr_warn_once!()' for the two
//! 'WARN_ONCE()' sites (the 'percpu_ref_kill_and_confirm()' double kill, and
//! the underflow report in the switch RCU callback) and the
//! 'percpu_ref_WARN_ON_ONCE()' helper for the others.  The 'WARN_ONCE()'
//! sites therefore print only the message: no header, no taint, no panic on
//! panic_on_warn, and the message drops the '%ps' release-function symbol.
//! The deviation is documented here and in the commit message, mirroring the
//! rcuref lib core.
//!
//! # Panics
//!
//! 'BUG_ON()' becomes 'bindings::BUG()', which never returns, mirroring the
//! C behavior of aborting on the impossible empty-percpu-pointer state.

use crate::ffi::{c_int, c_long, c_uint, c_void};
use core::mem::size_of;

use crate::bindings;
use crate::container_of;
use crate::error::code::ENOMEM;
use crate::sync::atomic::ordering::Relaxed;
use crate::sync::atomic::Atomic;

/// 'PERCPU_COUNT_BIAS' (lib/percpu-refcount.c): half of the unsigned long
/// range.  In percpu mode the atomic counter carries this bias so it cannot
/// reach zero before the percpu counts are collected.
const PERCPU_COUNT_BIAS: usize = 1usize << (usize::BITS - 1);

/// 'static atomic_t underflows' (lib/percpu-refcount.c): limiter for the
/// underflow error report.  Relaxed ordering is enough because the value only
/// caps the number of printed reports; it never synchronizes anything.
static UNDERFLOWS: Atomic<u32> = Atomic::new(0);

/// 'percpu_count_ptr()' (lib/percpu-refcount.c): the percpu counter pointer
/// stored in 'percpu_count_ptr' with the flag bits masked off.
///
/// # Safety
///
/// 'ref_' must point to an initialized 'percpu_ref'.
unsafe fn percpu_count_ptr(ref_: *mut bindings::percpu_ref) -> *mut c_void {
    // SAFETY: the caller guarantees a valid 'ref_'.
    let ptr = unsafe { (*ref_).percpu_count_ptr };
    (ptr & !(bindings::__PERCPU_REF_ATOMIC_DEAD as usize)) as *mut c_void
}

/// '__ref_is_percpu()' (include/linux/percpu-refcount.h): test whether the
/// ref still operates in percpu mode.
///
/// # Safety
///
/// 'ref_' must point to a 'percpu_ref' between init and exit.
unsafe fn ref_is_percpu(ref_: *mut bindings::percpu_ref) -> (bool, *mut c_void) {
    // SAFETY: READ_ONCE() in C; the volatile read pairs with the
    // smp_store_release() on the same field in switch_to_percpu().
    let ptr = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*ref_).percpu_count_ptr)) };
    if ptr & (bindings::__PERCPU_REF_ATOMIC_DEAD as usize) != 0 {
        return (false, core::ptr::null_mut());
    }
    (true, ptr as *mut c_void)
}

/// 'percpu_ref_is_dying()' (include/linux/percpu-refcount.h).
///
/// # Safety
///
/// 'ref_' must point to a 'percpu_ref' between init and exit.
unsafe fn ref_is_dying(ref_: *mut bindings::percpu_ref) -> bool {
    // SAFETY: the caller guarantees a valid 'ref_'; the DEAD bit is tested like
    // the C header inline does.
    let ptr = unsafe { (*ref_).percpu_count_ptr };
    ptr & (bindings::__PERCPU_REF_DEAD as usize) != 0
}

/// Body of 'percpu_ref_get_many()' (include/linux/percpu-refcount.h), the get
/// side of the ref.
///
/// # Safety
///
/// 'ref_' must point to a 'percpu_ref' between init and exit.
unsafe fn ref_get_many(ref_: *mut bindings::percpu_ref, nr: usize) {
    // SAFETY: mirrors rcu_read_lock() in percpu_ref_get_many().
    unsafe { bindings::rcu_read_lock() };
    // SAFETY: 'ref_' is valid per the function contract.
    let (percpu, percpu_count) = unsafe { ref_is_percpu(ref_) };
    if percpu {
        // SAFETY: percpu_count is the valid percpu pointer from
        // __ref_is_percpu().
        unsafe { bindings::percpu_ref_this_cpu_add(percpu_count.cast(), nr) };
    } else {
        // SAFETY: data is live while the ref is in use.
        let data = unsafe { (*ref_).data };
        // SAFETY: atomic_long_add() mirrors the C atomic path.
        unsafe { bindings::percpu_ref_atomic_long_add(nr as c_long, &raw mut (*data).count) };
    }
    // SAFETY: mirrors rcu_read_unlock() in percpu_ref_get_many().
    unsafe { bindings::rcu_read_unlock() };
}

/// Body of 'percpu_ref_put_many()' (include/linux/percpu-refcount.h), the put
/// side of the ref, including the release callback.
///
/// # Safety
///
/// 'ref_' must point to a 'percpu_ref' between init and exit.
unsafe fn ref_put_many(ref_: *mut bindings::percpu_ref, nr: usize) {
    // SAFETY: mirrors rcu_read_lock() in percpu_ref_put_many().
    unsafe { bindings::rcu_read_lock() };
    // SAFETY: 'ref_' is valid per the function contract.
    let (percpu, percpu_count) = unsafe { ref_is_percpu(ref_) };
    if percpu {
        // SAFETY: percpu_count is the valid percpu pointer from
        // __ref_is_percpu().
        unsafe { bindings::percpu_ref_this_cpu_sub(percpu_count.cast(), nr) };
    } else {
        // SAFETY: data is live while the ref is in use.
        let data = unsafe { (*ref_).data };
        // SAFETY: the sub-and-test mirrors atomic_long_sub_and_test().
        if unsafe {
            bindings::percpu_ref_atomic_long_sub_and_test(nr as c_long, &raw mut (*data).count)
        } {
            // SAFETY: percpu_ref_init() guarantees a non-NULL release callback,
            // so the C inline would call it unconditionally; unwrap_unchecked()
            // preserves the same contract instead of silently skipping.
            let release = unsafe { (*data).release.unwrap_unchecked() };
            // SAFETY: the release callback is the function passed to
            // percpu_ref_init(); it may not sleep.
            unsafe { release(ref_) };
        }
    }
    // SAFETY: mirrors rcu_read_unlock() in percpu_ref_put_many().
    unsafe { bindings::rcu_read_unlock() };
}

/// '__percpu_ref_exit()' (lib/percpu-refcount.c): release the percpu counters
/// of a ref.
///
/// # Safety
///
/// 'ref_' must point to an initialized 'percpu_ref' no longer in active
/// use.
unsafe fn exit_internal(ref_: *mut bindings::percpu_ref) {
    // SAFETY: the caller guarantees a valid 'ref_'.
    let percpu_count = unsafe { percpu_count_ptr(ref_) };
    if !percpu_count.is_null() {
        // SAFETY: data is read like the C does; it may be NULL.
        let data = unsafe { (*ref_).data };
        // SAFETY: non-NULL confirm_switch indicates switching in progress.
        let confirm = unsafe { (*data).confirm_switch };
        let switching = !data.is_null() && confirm.is_some();
        // SAFETY: WARN_ON_ONCE() mirror.
        unsafe { bindings::percpu_ref_WARN_ON_ONCE(switching) };
        // SAFETY: free_percpu() mirror.
        unsafe { bindings::percpu_ref_free_percpu(percpu_count) };
        // SAFETY: mark atomic-dead, like C.
        unsafe { (*ref_).percpu_count_ptr = bindings::__PERCPU_REF_ATOMIC_DEAD as usize };
    }
}

/// 'percpu_ref_noop_confirm_switch()' (lib/percpu-refcount.c): the
/// confirmation callback used when the caller of the switch did not provide
/// one.
///
/// # Safety
///
/// The callback contract: 'ref_' is the ref being switched and the function
/// may not block.
unsafe extern "C" fn noop_confirm_switch(_ref_: *mut bindings::percpu_ref) {}

/// A wait entry initialized like 'DEFINE_WAIT()': non-exclusive,
/// auto-removing, 'private' set to the current task.
///
/// # Safety
///
/// The returned entry is valid until it is finished with
/// 'bindings::finish_wait()'.
unsafe fn new_wait_entry() -> bindings::wait_queue_entry {
    let mut wait = bindings::wait_queue_entry {
        flags: 0,
        private: core::ptr::null_mut(),
        func: Some(bindings::autoremove_wake_function),
        entry: bindings::list_head {
            next: core::ptr::null_mut(),
            prev: core::ptr::null_mut(),
        },
    };
    // INIT_LIST_HEAD(&wait.entry): self-link.
    wait.entry.next = &raw mut wait.entry;
    wait.entry.prev = &raw mut wait.entry;
    // SAFETY: get_current() returns the running task, the 'private' member of
    // DEFINE_WAIT().
    wait.private = unsafe { bindings::get_current() }.cast::<c_void>();
    wait
}

/// 'wait_event(percpu_ref_switch_waitq, !data->confirm_switch)' mirror,
/// without the lock.
///
/// # Safety
///
/// 'data' must point to a live 'percpu_ref_data' whose switch completion
/// will be signaled through the switch waitqueue.
unsafe fn wait_switch_done(data: *mut bindings::percpu_ref_data) {
    // SAFETY: the waitqueue head lives in lib/percpu-refcount.c.
    let wq = unsafe { bindings::percpu_ref_switch_waitq_ptr() };
    // SAFETY: a fresh DEFINE_WAIT()-style entry.
    let mut wait = unsafe { new_wait_entry() };
    loop {
        // SAFETY: prepare_to_wait() adds the entry and sets the
        // uninterruptible task state, mirroring wait_event().
        unsafe { bindings::prepare_to_wait(wq, &raw mut wait, crate::task::TASK_UNINTERRUPTIBLE) };
        // SAFETY: the wake_up_all() in call_confirm_rcu() pairs with this
        // unlocked read; the volatile read makes the race explicit the same
        // way the C wait_event() condition reads the field without the lock.
        if unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*data).confirm_switch)) }
            .is_none()
        {
            break;
        }
        // SAFETY: schedule() mirrors the cmd in the wait_event() macro.
        unsafe { bindings::percpu_ref_schedule() };
    }
    // SAFETY: finish_wait() removes the entry and restores the task state,
    // mirroring wait_event().
    unsafe { bindings::finish_wait(wq, &raw mut wait) };
}

/// 'wait_event_lock_irq(percpu_ref_switch_waitq, !data->confirm_switch, lock)'
/// mirror.
///
/// # Safety
///
/// The caller must hold 'lock' with interrupts disabled and 'flags' saved,
/// exactly like the C macro requires, and 'data' must point to a live
/// 'percpu_ref_data' whose switch completion will be signaled through the
/// switch waitqueue.
unsafe fn wait_switch_done_lock_irq(
    lock: *mut bindings::spinlock_t,
    data: *mut bindings::percpu_ref_data,
    flags: *mut usize,
) {
    // SAFETY: the waitqueue head lives in lib/percpu-refcount.c.
    let wq = unsafe { bindings::percpu_ref_switch_waitq_ptr() };
    // SAFETY: a fresh DEFINE_WAIT()-style entry.
    let mut wait = unsafe { new_wait_entry() };
    loop {
        // SAFETY: prepare_to_wait() adds the entry and sets the
        // uninterruptible task state, mirroring wait_event_lock_irq().
        unsafe { bindings::prepare_to_wait(wq, &raw mut wait, crate::task::TASK_UNINTERRUPTIBLE) };
        // SAFETY: the confirm_switch field is guarded by the held lock, like
        // the C condition.
        if unsafe { (*data).confirm_switch.is_none() } {
            break;
        }
        // SAFETY: the caller holds the lock with interrupts off and flags
        // saved; this mirrors spin_unlock_irqrestore() in the macro.
        unsafe { bindings::spin_unlock_irqrestore(lock, *flags) };
        // SAFETY: schedule() mirrors the cmd in the macro.
        unsafe { bindings::percpu_ref_schedule() };
        // SAFETY: re-acquire with interrupts disabled, mirroring
        // spin_lock_irq() in the macro.
        unsafe { bindings::spin_lock_irq_disable(lock) };
    }
    // SAFETY: finish_wait() removes the entry and restores the task state,
    // mirroring wait_event_lock_irq().
    unsafe { bindings::finish_wait(wq, &raw mut wait) };
}

/// 'percpu_ref_call_confirm_rcu()' (lib/percpu-refcount.c): run the
/// confirmation callback and wake the waiters of a finished switch.
///
/// # Safety
///
/// 'rcu' must be the 'rcu' field of a live 'percpu_ref_data' whose switch
/// was queued with 'call_rcu_hurry()'.
unsafe fn call_confirm_rcu(rcu: *mut bindings::callback_head) {
    // SAFETY: rcu is the rcu field of a percpu_ref_data, so the container
    // pointer is in-bounds of the same allocation.
    let data = unsafe { container_of!(rcu, bindings::percpu_ref_data, rcu) };
    // SAFETY: data belongs to the queued switch.
    let ref_ = unsafe { (*data).ref_ };
    // SAFETY: switch_to_atomic() queued this callback with confirm_switch set
    // to the caller-provided callback or the noop function, never NULL.
    let confirm_switch = unsafe { (*data).confirm_switch.unwrap_unchecked() };
    // SAFETY: the confirm callback may not block (percpu_ref_switch_to_atomic()
    // contract).
    unsafe { confirm_switch(ref_) };
    // SAFETY: switching is complete; clear the in-progress marker.
    unsafe { (*data).confirm_switch = None };
    // SAFETY: wake_up_all() releases every waiter of the switch waitqueue.
    unsafe { bindings::percpu_ref_wake_up_all(bindings::percpu_ref_switch_waitq_ptr()) };
    // SAFETY: allow_reinit bitfield read mirrors the C condition.
    if !unsafe { (*data).allow_reinit() } {
        // SAFETY: mirrors __percpu_ref_exit(ref).
        unsafe { exit_internal(ref_) };
    }
    // SAFETY: drop the ref taken in switch_to_atomic(), mirroring
    // percpu_ref_put(ref).
    unsafe { ref_put_many(ref_, 1) };
}

/// 'percpu_ref_switch_to_atomic_rcu()' (lib/percpu-refcount.c): the RCU
/// callback that collects the percpu counts into the atomic counter.
///
/// # Safety
///
/// The RCU callback contract for 'call_rcu_hurry()'.
unsafe extern "C" fn switch_to_atomic_rcu(rcu: *mut bindings::callback_head) {
    // SAFETY: rcu is the rcu field of a percpu_ref_data, so the container
    // pointer is in-bounds of the same allocation.
    let data = unsafe { container_of!(rcu, bindings::percpu_ref_data, rcu) };
    // SAFETY: data belongs to the queued switch.
    let ref_ = unsafe { (*data).ref_ };
    // SAFETY: percpu_count_ptr() on the live ref.
    let percpu_count = unsafe { percpu_count_ptr(ref_) };
    let mut count: usize = 0;
    // SAFETY: the helper returns nr_cpu_ids, the for_each_possible_cpu()
    // bound.
    let nr_cpu_ids = unsafe { bindings::percpu_ref_nr_cpu_ids() };
    for cpu in 0..nr_cpu_ids {
        // SAFETY: cpu_possible() mirror.
        if !unsafe { bindings::percpu_ref_cpu_possible(cpu as c_int) } {
            continue;
        }
        // SAFETY: per_cpu_ptr() on the live percpu counter; the counters wrap
        // like C, so the sum wraps too.
        count = count.wrapping_add(unsafe {
            *bindings::percpu_ref_per_cpu_ptr(percpu_count, cpu as c_int).cast::<usize>()
        });
    }

    // SAFETY: atomic_long_read() of the live counter for the debug line.
    let global = unsafe { bindings::percpu_ref_atomic_long_read(&raw const (*data).count) };
    crate::pr_debug!("global {} percpu {}\n", global, count);

    // SAFETY: atomic_long_add((long)count - PERCPU_COUNT_BIAS) mirror; the
    // signed wraparound matches the C arithmetic under -fno-strict-overflow.
    unsafe {
        bindings::percpu_ref_atomic_long_add(
            (count as c_long).wrapping_sub(PERCPU_COUNT_BIAS as c_long),
            &raw mut (*data).count,
        )
    };

    // SAFETY: atomic_long_read() for the underflow check.
    if unsafe { bindings::percpu_ref_atomic_long_read(&raw const (*data).count) } <= 0 {
        // WARN_ONCE() deviation: pr_warn_once!() prints only the message, no
        // header, no taint, no panic_on_warn, and drops the %ps release
        // symbol (see the module documentation).
        crate::pr_warn_once!("percpu ref <= 0 after switching to atomic\n");
        // atomic_inc_return(&underflows) < 4 mirror; fetch_add returns the
        // old value, so the cap check reads < 3.
        if UNDERFLOWS.fetch_add(1, Relaxed) + 1 < 4 {
            crate::pr_err!("percpu_ref_switch_to_atomic_rcu(): percpu_ref underflow\n");
            // SAFETY: mem_dump_obj() on the live data object.
            unsafe { bindings::percpu_ref_mem_dump_obj(data.cast::<c_void>()) };
        }
    }

    // SAFETY: hand the switch over to the confirmation path.
    unsafe { call_confirm_rcu(rcu) };
}

/// '__percpu_ref_switch_to_atomic()' (lib/percpu-refcount.c): queue the
/// switch from percpu to atomic mode.
///
/// # Safety
///
/// The caller must hold the switch lock with interrupts disabled and
/// 'flags' saved.
unsafe fn switch_to_atomic(
    ref_: *mut bindings::percpu_ref,
    confirm_switch: bindings::percpu_ref_func_t,
) {
    // SAFETY: reads the ptr field under the switch lock, like C.
    let ptr = unsafe { (*ref_).percpu_count_ptr };
    if ptr & (bindings::__PERCPU_REF_ATOMIC as usize) != 0 {
        if let Some(confirm_switch) = confirm_switch {
            // SAFETY: the callback contract of percpu_ref_switch_to_atomic().
            unsafe { confirm_switch(ref_) };
        }
        return;
    }

    // SAFETY: switching from percpu to atomic under the lock.
    unsafe { (*ref_).percpu_count_ptr |= bindings::__PERCPU_REF_ATOMIC as usize };
    // SAFETY: data is live during the switch.
    let data = unsafe { (*ref_).data };
    // SAFETY: non-NULL confirm_switch is the in-progress marker; the noop
    // callback stands in when the caller did not provide one.
    unsafe { (*data).confirm_switch = Some(confirm_switch.unwrap_or(noop_confirm_switch)) };
    // SAFETY: put after confirmation, mirrors percpu_ref_get(ref).
    unsafe { ref_get_many(ref_, 1) };
    // SAFETY: call_rcu_hurry() with the rcu head embedded in the data.
    unsafe {
        bindings::percpu_ref_call_rcu_hurry(&raw mut (*data).rcu, Some(switch_to_atomic_rcu))
    };
}

/// '__percpu_ref_switch_to_percpu()' (lib/percpu-refcount.c): restore percpu
/// mode.
///
/// # Safety
///
/// The caller must hold the switch lock with interrupts disabled.
unsafe fn switch_to_percpu(ref_: *mut bindings::percpu_ref) {
    // SAFETY: percpu_count_ptr() on the live ref.
    let percpu_count = unsafe { percpu_count_ptr(ref_) };
    // BUG_ON(!percpu_count): the counters must exist in percpu mode; the
    // helper aborts like the C macro.
    if percpu_count.is_null() {
        // SAFETY: BUG() never returns.
        unsafe { bindings::BUG() };
    }

    // SAFETY: the atomic-mode check mirrors C.
    let ptr = unsafe { (*ref_).percpu_count_ptr };
    if ptr & (bindings::__PERCPU_REF_ATOMIC as usize) == 0 {
        return;
    }

    // SAFETY: data is live during the switch.
    let data = unsafe { (*ref_).data };
    // SAFETY: WARN_ON_ONCE(!ref->data->allow_reinit) mirror; bail like C.
    if unsafe { bindings::percpu_ref_WARN_ON_ONCE(!(*data).allow_reinit()) } {
        return;
    }

    // SAFETY: add the bias back to the atomic counter.
    unsafe {
        bindings::percpu_ref_atomic_long_add(PERCPU_COUNT_BIAS as c_long, &raw mut (*data).count)
    };

    // SAFETY: the helper returns nr_cpu_ids, the for_each_possible_cpu()
    // bound.
    let nr_cpu_ids = unsafe { bindings::percpu_ref_nr_cpu_ids() };
    for cpu in 0..nr_cpu_ids {
        // SAFETY: cpu_possible() mirror.
        if !unsafe { bindings::percpu_ref_cpu_possible(cpu as c_int) } {
            continue;
        }
        // SAFETY: per_cpu_ptr() zeroing mirrors C; the later
        // smp_store_release() makes the zeroing visible to the READ_ONCE() in
        // __ref_is_percpu().
        unsafe {
            bindings::percpu_ref_per_cpu_ptr(percpu_count, cpu as c_int)
                .cast::<usize>()
                .write(0)
        };
    }

    // SAFETY: smp_store_release() clears the ATOMIC flag, paired with the
    // READ_ONCE() in __ref_is_percpu().
    unsafe {
        bindings::percpu_ref_smp_store_release(
            &raw mut (*ref_).percpu_count_ptr,
            (*ref_).percpu_count_ptr & !(bindings::__PERCPU_REF_ATOMIC as usize),
        )
    };
}

/// '__percpu_ref_switch_mode()' (lib/percpu-refcount.c): wait for a previous
/// switch to finish, then switch according to the current mode flags.
///
/// # Safety
///
/// The caller must hold the switch lock with interrupts disabled and
/// 'flags' saved.
unsafe fn switch_mode(
    ref_: *mut bindings::percpu_ref,
    confirm_switch: bindings::percpu_ref_func_t,
    flags: *mut usize,
) {
    // SAFETY: data is live under the lock.
    let data = unsafe { (*ref_).data };
    // SAFETY: the accessor returns the C-side switch lock.
    let lock = unsafe { bindings::percpu_ref_switch_lock_ptr() };
    // SAFETY: lockdep_assert_held() mirror.
    unsafe { bindings::spin_assert_is_held(lock) };
    // SAFETY: wait for the previous switch to complete.
    unsafe { wait_switch_done_lock_irq(lock, data, flags) };

    // SAFETY: force_atomic bitfield read mirrors the C condition.
    let force_atomic = unsafe { (*data).force_atomic() };
    // SAFETY: 'ref_' is valid per the function contract.
    let dying = unsafe { ref_is_dying(ref_) };
    if force_atomic || dying {
        // SAFETY: switch to atomic under the held lock.
        unsafe { switch_to_atomic(ref_, confirm_switch) };
    } else {
        // SAFETY: switch back to percpu under the held lock.
        unsafe { switch_to_percpu(ref_) };
    }
}

/// 'percpu_ref_init()', C ABI entry point, see include/linux/percpu-refcount.h.
///
/// Initialize a percpu refcount: allocate the percpu counters and the shared
/// data, and set the start state according to the 'PERCPU_REF_INIT_*' flags.
///
/// # Safety
///
/// 'ref_' must point to caller-owned storage for 'struct percpu_ref' and
/// must not be used concurrently until this call returns 0.  'release' may
/// not sleep.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn percpu_ref_init_rs(
    ref_: *mut bindings::percpu_ref,
    release: bindings::percpu_ref_func_t,
    flags: c_uint,
    gfp: u32,
) -> c_int {
    // max_t(size_t, 1 << __PERCPU_REF_FLAG_BITS, __alignof__(unsigned long)).
    let align = core::cmp::max(
        1usize << (bindings::__PERCPU_REF_FLAG_BITS as usize),
        core::mem::align_of::<usize>(),
    );
    let mut start_count: usize = 0;

    // SAFETY: __alloc_percpu_gfp() of one counter with the flag-safe
    // alignment.
    let ptr = unsafe { bindings::percpu_ref_alloc_percpu(size_of::<usize>(), align, gfp) };
    if ptr.is_null() {
        return ENOMEM.to_errno() as c_int;
    }
    // SAFETY: the allocation is aligned to at least __PERCPU_REF_FLAG_BITS
    // bits, so the low flag bits of the stored pointer are clear, like C.
    unsafe { (*ref_).percpu_count_ptr = ptr as usize };

    // SAFETY: kzalloc_obj(*ref->data, gfp) via kzalloc() with the size of the
    // bindgen layout.
    let data = unsafe { bindings::percpu_ref_kzalloc(size_of::<bindings::percpu_ref_data>(), gfp) }
        .cast::<bindings::percpu_ref_data>();
    if data.is_null() {
        // SAFETY: free the percpu counter allocated above.
        unsafe { bindings::percpu_ref_free_percpu(ptr) };
        // SAFETY: reset the pointer field like C.
        unsafe { (*ref_).percpu_count_ptr = 0 };
        return ENOMEM.to_errno() as c_int;
    }

    // SAFETY: exclusive initialization of the freshly zeroed data object.
    unsafe {
        (*data).set_force_atomic(flags & bindings::PERCPU_REF_INIT_ATOMIC != 0);
        (*data).set_allow_reinit(flags & bindings::PERCPU_REF_ALLOW_REINIT != 0);
    }

    if flags & (bindings::PERCPU_REF_INIT_ATOMIC | bindings::PERCPU_REF_INIT_DEAD) != 0 {
        // SAFETY: mark atomic and allow reinit, like C.
        unsafe {
            (*ref_).percpu_count_ptr |= bindings::__PERCPU_REF_ATOMIC as usize;
            (*data).set_allow_reinit(true);
        }
    } else {
        start_count = start_count.wrapping_add(PERCPU_COUNT_BIAS);
    }

    if flags & bindings::PERCPU_REF_INIT_DEAD != 0 {
        // SAFETY: mark dead, like C.
        unsafe { (*ref_).percpu_count_ptr |= bindings::__PERCPU_REF_DEAD as usize };
    } else {
        start_count = start_count.wrapping_add(1);
    }

    // SAFETY: store the initial count, the callbacks and the back pointer.
    unsafe {
        bindings::percpu_ref_atomic_long_set(&raw mut (*data).count, start_count as c_long);
        (*data).release = release;
        (*data).confirm_switch = None;
        (*data).ref_ = ref_;
        (*ref_).data = data;
    }
    0
}

/// 'percpu_ref_exit()', C ABI entry point, see include/linux/percpu-refcount.h.
///
/// Undo 'percpu_ref_init()': release the percpu counters, fold the remaining
/// count into the pointer and free the shared data.
///
/// # Safety
///
/// The caller must ensure that 'ref_' is no longer in active use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn percpu_ref_exit_rs(ref_: *mut bindings::percpu_ref) {
    // SAFETY: data is read before __percpu_ref_exit() may clear it, like C.
    let data = unsafe { (*ref_).data };
    // SAFETY: mirrors __percpu_ref_exit(ref).
    unsafe { exit_internal(ref_) };

    if data.is_null() {
        return;
    }

    // SAFETY: the accessor returns the C-side switch lock.
    let lock = unsafe { bindings::percpu_ref_switch_lock_ptr() };
    let mut flags: usize = 0;
    // SAFETY: spin_lock_irqsave() mirror.
    unsafe { bindings::spin_lock_irqsave(lock, &raw mut flags) };
    // SAFETY: fold the count into the high bits of the pointer and detach the
    // data, like C.
    unsafe {
        (*ref_).percpu_count_ptr |= (bindings::percpu_ref_atomic_long_read(&raw const (*data).count)
            as usize)
            << (bindings::__PERCPU_REF_FLAG_BITS as usize);
        (*ref_).data = core::ptr::null_mut();
    }
    // SAFETY: spin_unlock_irqrestore() mirror.
    unsafe { bindings::spin_unlock_irqrestore(lock, flags) };
    // SAFETY: kfree(data).
    unsafe { bindings::percpu_ref_kfree(data.cast::<c_void>()) };
}

/// 'percpu_ref_switch_to_atomic()', C ABI entry point, see
/// include/linux/percpu-refcount.h.
///
/// Schedule the switch of 'ref_' to atomic mode; 'confirm_switch' runs once
/// the switch completes and may not block.
///
/// # Safety
///
/// 'ref_' must point to a 'percpu_ref' between init and exit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn percpu_ref_switch_to_atomic_rs(
    ref_: *mut bindings::percpu_ref,
    confirm_switch: bindings::percpu_ref_func_t,
) {
    // SAFETY: the accessor returns the C-side switch lock.
    let lock = unsafe { bindings::percpu_ref_switch_lock_ptr() };
    let mut flags: usize = 0;
    // SAFETY: spin_lock_irqsave() mirror.
    unsafe { bindings::spin_lock_irqsave(lock, &raw mut flags) };
    // SAFETY: data is live under the lock.
    let data = unsafe { (*ref_).data };
    // SAFETY: the force_atomic flag stays sticky, like C.
    unsafe { (*data).set_force_atomic(true) };
    // SAFETY: __percpu_ref_switch_mode() under the lock.
    unsafe { switch_mode(ref_, confirm_switch, &raw mut flags) };
    // SAFETY: spin_unlock_irqrestore() mirror.
    unsafe { bindings::spin_unlock_irqrestore(lock, flags) };
}

/// 'percpu_ref_switch_to_atomic_sync()', C ABI entry point, see
/// include/linux/percpu-refcount.h.
///
/// Switch 'ref_' to atomic mode and wait for the switch to complete.  The
/// caller must ensure that no other thread will switch back to percpu mode.
///
/// # Safety
///
/// 'ref_' must point to a 'percpu_ref' between init and exit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn percpu_ref_switch_to_atomic_sync_rs(ref_: *mut bindings::percpu_ref) {
    // SAFETY: forward to the async variant with no confirm callback.
    unsafe { percpu_ref_switch_to_atomic_rs(ref_, None) };
    // SAFETY: re-read ref->data after the switch, like C.
    let data = unsafe { (*ref_).data };
    // SAFETY: wait_event() mirror.
    unsafe { wait_switch_done(data) };
}

/// 'percpu_ref_switch_to_percpu()', C ABI entry point, see
/// include/linux/percpu-refcount.h.
///
/// Switch 'ref_' back to percpu mode, reversing the sticky atomic state.
///
/// # Safety
///
/// 'ref_' must point to a 'percpu_ref' between init and exit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn percpu_ref_switch_to_percpu_rs(ref_: *mut bindings::percpu_ref) {
    // SAFETY: the accessor returns the C-side switch lock.
    let lock = unsafe { bindings::percpu_ref_switch_lock_ptr() };
    let mut flags: usize = 0;
    // SAFETY: spin_lock_irqsave() mirror.
    unsafe { bindings::spin_lock_irqsave(lock, &raw mut flags) };
    // SAFETY: data is live under the lock.
    let data = unsafe { (*ref_).data };
    // SAFETY: the force_atomic flag is cleared, like C.
    unsafe { (*data).set_force_atomic(false) };
    // SAFETY: __percpu_ref_switch_mode() under the lock.
    unsafe { switch_mode(ref_, None, &raw mut flags) };
    // SAFETY: spin_unlock_irqrestore() mirror.
    unsafe { bindings::spin_unlock_irqrestore(lock, flags) };
}

/// 'percpu_ref_kill_and_confirm()', C ABI entry point, see
/// include/linux/percpu-refcount.h.
///
/// Drop the initial ref and schedule the kill confirmation.
///
/// # Safety
///
/// 'ref_' must point to a 'percpu_ref' between init and exit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn percpu_ref_kill_and_confirm_rs(
    ref_: *mut bindings::percpu_ref,
    confirm_kill: bindings::percpu_ref_func_t,
) {
    // SAFETY: the accessor returns the C-side switch lock.
    let lock = unsafe { bindings::percpu_ref_switch_lock_ptr() };
    let mut flags: usize = 0;
    // SAFETY: spin_lock_irqsave() mirror.
    unsafe { bindings::spin_lock_irqsave(lock, &raw mut flags) };
    // WARN_ONCE() deviation: pr_warn_once!() prints only the message and
    // drops the %ps release symbol (see the module documentation).
    // SAFETY: 'ref_' is valid per the function contract.
    if unsafe { ref_is_dying(ref_) } {
        crate::pr_warn_once!("percpu_ref_kill_and_confirm called more than once!\n");
    }
    // SAFETY: mark the ref dead, like C.
    unsafe { (*ref_).percpu_count_ptr |= bindings::__PERCPU_REF_DEAD as usize };
    // SAFETY: __percpu_ref_switch_mode() under the lock.
    unsafe { switch_mode(ref_, confirm_kill, &raw mut flags) };
    // SAFETY: drop the initial ref (percpu_ref_put(ref)).
    unsafe { ref_put_many(ref_, 1) };
    // SAFETY: spin_unlock_irqrestore() mirror.
    unsafe { bindings::spin_unlock_irqrestore(lock, flags) };
}

/// 'percpu_ref_is_zero()', C ABI entry point, see
/// include/linux/percpu-refcount.h.
///
/// Test whether 'ref_' reached zero.
///
/// # Safety
///
/// 'ref_' must point to a 'percpu_ref' between init and exit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn percpu_ref_is_zero_rs(ref_: *mut bindings::percpu_ref) -> bool {
    // SAFETY: 'ref_' is valid per the function contract.
    let (percpu, _percpu_count) = unsafe { ref_is_percpu(ref_) };
    if percpu {
        return false;
    }

    // SAFETY: the accessor returns the C-side switch lock.
    let lock = unsafe { bindings::percpu_ref_switch_lock_ptr() };
    let mut flags: usize = 0;
    // SAFETY: spin_lock_irqsave() mirror; protects from being destroyed.
    unsafe { bindings::spin_lock_irqsave(lock, &raw mut flags) };
    // SAFETY: data is read under the lock; it may be NULL.
    let data = unsafe { (*ref_).data };
    let count = if data.is_null() {
        // SAFETY: the count was folded into the high bits of the pointer by
        // percpu_ref_exit().
        (unsafe { (*ref_).percpu_count_ptr }) >> (bindings::__PERCPU_REF_FLAG_BITS as usize)
    } else {
        // SAFETY: live atomic counter read.
        (unsafe { bindings::percpu_ref_atomic_long_read(&raw const (*data).count) }) as usize
    };
    // SAFETY: spin_unlock_irqrestore() mirror.
    unsafe { bindings::spin_unlock_irqrestore(lock, flags) };

    count == 0
}

/// 'percpu_ref_reinit()', C ABI entry point, see
/// include/linux/percpu-refcount.h.
///
/// Re-initialize 'ref_' so that it is in the same state as when
/// 'percpu_ref_init()' finished, ignoring 'PERCPU_REF_INIT_DEAD'.
///
/// # Safety
///
/// 'ref_' must have been initialized successfully and reached 0 but not
/// exited.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn percpu_ref_reinit_rs(ref_: *mut bindings::percpu_ref) {
    // SAFETY: WARN_ON_ONCE(!percpu_ref_is_zero(ref)) mirror.
    let zero = unsafe { percpu_ref_is_zero_rs(ref_) };
    // SAFETY: WARN_ON_ONCE() mirror; the condition is the C condition.
    unsafe { bindings::percpu_ref_WARN_ON_ONCE(!zero) };
    // SAFETY: percpu_ref_resurrect(ref).
    unsafe { percpu_ref_resurrect_rs(ref_) };
}

/// 'percpu_ref_resurrect()', C ABI entry point, see
/// include/linux/percpu-refcount.h.
///
/// Modify 'ref_' so that it is in the same state as before
/// 'percpu_ref_kill()' was called.
///
/// # Safety
///
/// 'ref_' must be dead but must not yet have exited, and the caller must
/// guarantee that 'ref_'s release callback does not free 'ref_' while this
/// function is in progress.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn percpu_ref_resurrect_rs(ref_: *mut bindings::percpu_ref) {
    // SAFETY: the accessor returns the C-side switch lock.
    let lock = unsafe { bindings::percpu_ref_switch_lock_ptr() };
    let mut flags: usize = 0;
    // SAFETY: spin_lock_irqsave() mirror.
    unsafe { bindings::spin_lock_irqsave(lock, &raw mut flags) };
    // SAFETY: WARN_ON_ONCE(!percpu_ref_is_dying(ref)) mirror.
    let dying = unsafe { ref_is_dying(ref_) };
    // SAFETY: WARN_ON_ONCE() mirror; the condition is the C condition.
    unsafe { bindings::percpu_ref_WARN_ON_ONCE(!dying) };
    // SAFETY: WARN_ON_ONCE(__ref_is_percpu(ref, &percpu_count)) mirror.
    let (percpu, _percpu_count) = unsafe { ref_is_percpu(ref_) };
    // SAFETY: WARN_ON_ONCE() mirror; the condition is the C condition.
    unsafe { bindings::percpu_ref_WARN_ON_ONCE(percpu) };
    // SAFETY: clear the DEAD flag, like C.
    unsafe { (*ref_).percpu_count_ptr &= !(bindings::__PERCPU_REF_DEAD as usize) };
    // SAFETY: take the resurrected reference (percpu_ref_get(ref)).
    unsafe { ref_get_many(ref_, 1) };
    // SAFETY: __percpu_ref_switch_mode() under the lock.
    unsafe { switch_mode(ref_, None, &raw mut flags) };
    // SAFETY: spin_unlock_irqrestore() mirror.
    unsafe { bindings::spin_unlock_irqrestore(lock, flags) };
}
