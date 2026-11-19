// SPDX-License-Identifier: GPL-2.0

//! Slowpaths of the scalable RCU-managed reference counter (lib/rcuref.c).
//!
//! The fast paths live in include/linux/rcuref.h as C inline functions and
//! keep calling the two exported slowpaths.  With CONFIG_RUST=y the slowpaths
//! are implemented here; lib/rcuref.c keeps same-name forwarders and the
//! EXPORT_SYMBOL_GPL()s.  With CONFIG_RUST=n the original C implementation is
//! used instead, so a kernel without Rust support still links.
//!
//! # Zones
//!
//! The counter is an u32 partitioned into zones, matching lib/rcuref.c:
//!
//! | Range | Meaning |
//! | --- | --- |
//! | 0x0000_0000 - 0x7FFF_FFFF | valid, one reference minimum |
//! | 0x8000_0000 - 0xBFFF_FFFF | saturation, get()/put() restore the marker |
//! | 0xC000_0000 - 0xFFFF_FFFE | dead, get() fails and restores the marker |
//! | 0xFFFF_FFFF | last reference dropped, put() marks dead |
//!
//! # Warning behavior
//!
//! The C slowpaths use WARN_ONCE() which emits a full WARN header with a
//! stack trace, taints the kernel and honors panic_on_warn.  The Rust
//! slowpaths use pr_warn_once!(), which fires once per callsite like the C
//! but prints only the message: no header, no taint, no panic on
//! panic_on_warn.  The deviation is documented here and in the commit
//! message, mirroring the sha3 lib core.
//!
//! # Memory ordering
//!
//! The get() slowpath reads the counter relaxed; whatever made the object
//! reachable orders the acquire.  The put() slowpath marks the counter dead
//! with a release compare-exchange and provides acquire ordering on success
//! through smp_acquire__after_ctrl_dep(), mirroring lib/rcuref.c.

use crate::bindings;
use crate::sync::atomic::ordering::{Relaxed, Release};
use crate::sync::atomic::Atomic;

/// First valid counter value, matching RCUREF_ONEREF in lib/rcuref.c.
pub const ONEREF: u32 = 0x0000_0000;
/// Largest valid counter value, matching RCUREF_MAXREF in lib/rcuref.c.
pub const MAXREF: u32 = 0x7fff_ffff;
/// Saturation zone marker, matching RCUREF_SATURATED in lib/rcuref.c.
pub const SATURATED: u32 = 0xa000_0000;
/// Dead zone start, matching RCUREF_RELEASED in lib/rcuref.c.
pub const RELEASED: u32 = 0xc000_0000;
/// Dead zone marker, matching RCUREF_DEAD in lib/rcuref.c.
pub const DEAD: u32 = 0xe000_0000;
/// Last reference dropped, matching RCUREF_NOREF in lib/rcuref.c.
pub const NOREF: u32 = 0xffff_ffff;

/// Slowpath of rcuref_get(), mirroring rcuref_get_slowpath() in lib/rcuref.c.
///
/// Invoked when the fastpath increment left the counter outside of the valid
/// zone.
///
/// Returns false if the counter was already marked dead, true if the counter
/// is saturated, which prevents the object from being deconstructed ever.
pub fn get_slowpath(atomic: &Atomic<i32>) -> bool {
    let cnt = atomic.load(Relaxed) as u32;

    // If the counter was already marked dead, undo the increment so it stays
    // in the middle of the dead zone and return fail.
    if cnt >= RELEASED {
        atomic.store(DEAD as i32, Relaxed);
        return false;
    }

    // If it was saturated, warn and restore the saturation marker.  This
    // keeps it in the middle of the saturation zone and prevents the counter
    // from overflowing.  This leaks the object memory, but prevents the
    // obvious reference count overflow damage.
    if cnt > MAXREF {
        crate::pr_warn_once!(
            "rcuref saturated - leaking memory
"
        );
        atomic.store(SATURATED as i32, Relaxed);
    }
    true
}

/// Slowpath of __rcuref_put(), mirroring rcuref_put_slowpath() in
/// lib/rcuref.c.
///
/// cnt is the value returned by the fastpath decrement.
///
/// Returns true if this was the last reference with no future references
/// possible, which signals the caller that it can safely schedule the object
/// for deconstruction.  Returns false if there are still active references
/// or the put() raced with a concurrent get()/put() pair.
pub fn put_slowpath(atomic: &Atomic<i32>, cnt: u32) -> bool {
    // Did this drop the last reference?
    if cnt == NOREF {
        // Carefully try to set the counter to DEAD.  This can fail if a
        // concurrent get() operation has elevated it again or the
        // corresponding put() even marked it dead already.  Both are valid
        // situations and do not require a retry.  If this fails the caller
        // is not allowed to deconstruct the object.
        //
        // Atomic::cmpxchg() drives the same atomic_try_cmpxchg_release()
        // helper as C (sync/atomic.rs try_cmpxchg is crate-private, the
        // public wrapper keeps the Release-on-success semantics), and the
        // value read back on failure is discarded exactly like C discards
        // the updated *cnt.
        if atomic.cmpxchg(NOREF as i32, DEAD as i32, Release).is_err() {
            return false;
        }

        // The caller can safely schedule the object for deconstruction.
        // Provide acquire ordering, mirroring smp_acquire__after_ctrl_dep().
        // SAFETY: no preconditions; the helper has no memory side effects
        // beyond the barrier it wraps.  The binding name drops the
        // rust_helper_ prefix (rust/Makefile rewrites it via link_name).
        unsafe { bindings::smp_acquire__after_ctrl_dep() };
        return true;
    }

    // If the counter was already in the dead zone, then this put() operation
    // is imbalanced.  Warn, put the counter back to DEAD and tell the caller
    // to not deconstruct the object.
    if cnt >= RELEASED {
        crate::pr_warn_once!(
            "rcuref - imbalanced put()
"
        );
        atomic.store(DEAD as i32, Relaxed);
        return false;
    }

    // This is a put() operation on a saturated counter.  Restore the mean
    // saturation value and tell the caller to not deconstruct the object.
    if cnt > MAXREF {
        atomic.store(SATURATED as i32, Relaxed);
    }
    false
}
