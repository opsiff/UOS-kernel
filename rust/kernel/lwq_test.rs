// SPDX-License-Identifier: GPL-2.0

//! Boot-time test for the Rust lwq implementation.
//!
//! Mirrors the C test in lib/lwq.c, the CONFIG_LWQ_TEST block that builds
//! only when CONFIG_RUST=n: eight threads cycle one hundred nodes through
//! the queue ten thousand times each, then the main thread drains the queue
//! and exercises lwq_dequeue_all() and the safe iteration over a detached
//! chain.  This module is built-in when CONFIG_LWQ_TEST=y, so the RUST=y
//! kernel keeps the same boot-time coverage as the RUST=n one.

use core::ffi::{c_int, c_void};
use core::ptr::null_mut;

use kernel::alloc::flags::GFP_KERNEL;
use kernel::prelude::*;
use kernel::str::CString;
use kernel::{bindings, container_of};

module! {
    type: LwqTestModule,
    name: "lwq_test",
    description: "Boot-time test for the Rust lwq implementation",
    license: "GPL",
}

struct LwqTestModule;

/// A test node, the Rust counterpart of `struct tnode` in lib/lwq.c.
#[repr(C)]
struct Tnode {
    n: bindings::lwq_node,
    i: c_int,
    c: c_int,
}

/// State shared between a waiting thread and its condition callback.
#[repr(C)]
struct WaitState {
    q: *mut bindings::lwq,
    slot: *mut *mut bindings::lwq_node,
}

const NTHREADS: usize = 8;
const NNODES: usize = 100;
const LOOPS: c_int = 10000;

// SAFETY: `data` must point to a WaitState whose queue stays alive for the
// whole wait.
unsafe extern "C" fn lwq_test_poll(data: *mut c_void) -> bool {
    // SAFETY: the wait_var_event contract passes the WaitState we built.
    let state = unsafe { &mut *data.cast::<WaitState>() };
    // SAFETY: state.q is the shared initialized queue.
    let node = unsafe { bindings::__lwq_dequeue(state.q) }.cast::<bindings::lwq_node>();
    // SAFETY: state.slot is writable storage owned by the waiting thread.
    unsafe { *state.slot = node };
    !node.is_null()
}

// SAFETY: `data` must point to an initialized `struct lwq` that stays alive
// for the whole test, as in lwq_exercise() in lib/lwq.c:82-96.
unsafe extern "C" fn lwq_exercise(data: *mut c_void) -> c_int {
    let q = data.cast::<bindings::lwq>();
    for _ in 0..LOOPS {
        let mut slot: *mut bindings::lwq_node = null_mut();
        let mut state = WaitState {
            q,
            slot: &raw mut slot,
        };
        // SAFETY: q is the shared initialized queue; state outlives the wait.
        unsafe {
            bindings::wait_var_event_cond(q, Some(lwq_test_poll), (&raw mut state).cast::<c_void>())
        };
        // SAFETY: the condition returned true, so slot holds a live node we
        // dequeued; the owner box keeps it alive.
        let t = unsafe { container_of!(slot, Tnode, n) };
        // SAFETY: t is a live Tnode.
        unsafe { (*t).c += 1 };
        // SAFETY: re-enqueue the node through the header ABI, as the C test
        // does.
        if unsafe { bindings::lwq_enqueue(&raw mut (*t).n, q) } {
            // SAFETY: q is the wait-var key the other threads sleep on.
            unsafe { bindings::wake_up_var(q.cast::<c_void>()) };
        }
    }
    // SAFETY: standard kthread idle loop, mirrors lib/lwq.c:93-95.
    while !unsafe { bindings::kthread_should_stop() } {
        unsafe {
            bindings::schedule_timeout_idle(1);
        }
    }
    0
}

impl kernel::Module for LwqTestModule {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        pr_info!("testing lwq....\n");
        // SAFETY: the helper allocates and initializes the queue.
        let q = unsafe { bindings::lwq_alloc(bindings::GFP_KERNEL) };
        if q.is_null() {
            return Err(ENOMEM);
        }

        let mut boxes: [Option<KBox<Tnode>>; NNODES] = core::array::from_fn(|_| None);
        for i in 0..NNODES {
            let node = Tnode {
                n: Default::default(),
                i: i as c_int,
                c: 0,
            };
            let mut b = KBox::new(node, GFP_KERNEL)?;
            // SAFETY: b.n is embedded in a live heap allocation we keep in
            // boxes; the queue only links it.
            if unsafe { bindings::lwq_enqueue(&raw mut b.n, q) } {
                // SAFETY: q is the wait-var key the threads sleep on.
                unsafe { bindings::wake_up_var(q.cast::<c_void>()) };
            }
            boxes[i] = Some(b);
        }
        pr_info!(" lwq: run some threads\n");

        let mut threads: [*mut bindings::task_struct; NTHREADS] = [null_mut(); NTHREADS];
        for (i, t) in threads.iter_mut().enumerate() {
            let name = CString::try_from_fmt(format_args!("lwq-test-{}", i))?;
            // SAFETY: lwq_exercise matches the kthread_run threadfn contract;
            // q is the initialized queue, stable for the whole test.
            let task = unsafe {
                bindings::kthread_run_name(
                    Some(lwq_exercise),
                    q.cast::<c_void>(),
                    name.as_char_ptr(),
                )
            };
            // SAFETY: task is a task_struct pointer or an error pointer.
            if !unsafe { bindings::lwq_is_err_or_null(task.cast_const().cast::<c_void>()) } {
                *t = task;
            }
        }
        // SAFETY: every non-null slot is a live kthread we started.
        for t in threads.iter().filter(|t| !t.is_null()) {
            unsafe { bindings::kthread_stop(*t) };
        }

        pr_info!(" lwq: dequeue first 50:");
        for i in 0..50 {
            if i != 0 && i % 10 == 0 {
                kernel::pr_cont!("\n");
                pr_info!(" lwq: ... ");
            }
            // SAFETY: q is the initialized queue.
            let node = unsafe { bindings::__lwq_dequeue(q) };
            if !node.is_null() {
                // SAFETY: node points into a live Tnode we own in boxes.
                let t = unsafe { container_of!(node, Tnode, n.node) };
                // SAFETY: t is a live Tnode.
                kernel::pr_cont!(" {}({})", unsafe { (*t).i }, unsafe { (*t).c });
                let idx = unsafe { (*t).i } as usize;
                // Freeing the node the C test kfree's here; dropping the box
                // releases the allocation.
                boxes[idx].take();
            }
        }
        kernel::pr_cont!("\n");

        // SAFETY: q is the initialized queue.
        let mut l = unsafe { bindings::lwq_dequeue_all(q) };
        pr_info!(" lwq: delete the multiples of 3 (test lwq_for_each_safe())\n");
        let mut ep: *mut *mut bindings::llist_node = &raw mut l;
        // SAFETY: the chain is detached; nodes are owned by this call.
        while !unsafe { *ep }.is_null() {
            let node = unsafe { *ep };
            // SAFETY: node points into a live Tnode we own in boxes.
            let t = unsafe { container_of!(node, Tnode, n.node) };
            let idx = unsafe { (*t).i } as usize;
            if idx % 3 == 0 {
                // SAFETY: plain write, mirrors C's t->i = -1.
                unsafe { (*t).i = -1 };
                // SAFETY: read the successor before freeing below.
                let next = unsafe { (*node).next };
                // Removing the node from the chain and freeing it, the same
                // kfree the C test does here.
                boxes[idx].take();
                // SAFETY: ep points at the list head or a live node field.
                unsafe { *ep = next };
            } else {
                // SAFETY: advance to the successor field, mirroring the
                // increment clause of lwq_for_each_safe().
                ep = unsafe { &raw mut (*node).next };
            }
        }
        if !l.is_null() {
            // SAFETY: l is the remaining detached chain; re-enqueue as a
            // batch, as the C test does.
            let _ = unsafe { bindings::lwq_enqueue_batch(l, q) };
        }

        pr_info!(" lwq: dequeue remaining:");
        loop {
            // SAFETY: q is the initialized queue.
            let node = unsafe { bindings::__lwq_dequeue(q) };
            if node.is_null() {
                break;
            }
            // SAFETY: node points into a live Tnode we own in boxes.
            let t = unsafe { container_of!(node, Tnode, n.node) };
            let idx = unsafe { (*t).i } as usize;
            // SAFETY: t is a live Tnode.
            kernel::pr_cont!(" {}", unsafe { (*t).i });
            boxes[idx].take();
        }
        kernel::pr_cont!("\n");

        // SAFETY: the queue is drained; releasing the allocation.
        unsafe { bindings::lwq_free(q) };
        Ok(LwqTestModule)
    }
}
