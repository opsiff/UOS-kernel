/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KUnit internal header for device helpers
 *
 * Header for KUnit-internal driver / bus management.
 *
 * Copyright (C) 2023, Google LLC.
 * Author: David Gow <davidgow@google.com>
 */

#ifndef _KUNIT_DEVICE_IMPL_H
#define _KUNIT_DEVICE_IMPL_H

// For internal use only -- registers the kunit_bus.
int kunit_bus_init(void);
// For internal use only -- unregisters the kunit_bus.
void kunit_bus_shutdown(void);

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/kunit_device.rs and lib/kunit/device.c forwards through these
 * symbols.  Remove together with the forwarders.
 */
#ifdef CONFIG_RUST
int kunit_bus_init_rs(struct module *owner);
void kunit_bus_shutdown_rs(void);
#endif

#endif //_KUNIT_DEVICE_IMPL_H
