// SPDX-License-Identifier: GPL-2.0

#include <linux/debug_locks.h>

/*
 * `__debug_locks_off()` is a `static __always_inline`
 * (include/linux/debug_locks.h:14) that no C object instantiates, so
 * bindgen does not emit a callable symbol for it.  This helper is the
 * canonical way to reach the `xchg(&debug_locks, 0)` exchange from Rust.
 */
__rust_helper int rust_helper_debug_locks_xchg_off(void)
{
	return __debug_locks_off();
}
