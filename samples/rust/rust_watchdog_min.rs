// SPDX-License-Identifier: GPL-2.0

//! Rust watchdog minimal sample.
//!
//! A watchdog device with the mandatory `start` callback plus `stop` and
//! `ping`, registered from module init and unregistered on drop. It mirrors
//! the `softdog` watchdog (drivers/watchdog/softdog.c).
//!
//! Watchdog core requires `stop` or `max_hw_heartbeat_ms` to register
//! (watchdog_core.c:251), so the sample implements `stop`.

use kernel::{bindings, macros::vtable, prelude::*, watchdog, ModuleMetadata, ThisModule};

struct WatchdogMin;

#[vtable]
impl watchdog::Ops for WatchdogMin {
    fn start(&mut self) -> Result {
        Ok(())
    }

    fn stop(&mut self) -> Result {
        Ok(())
    }

    fn ping(&mut self) -> Result {
        Ok(())
    }
}

struct OpsTable(bindings::watchdog_ops);

// SAFETY: The table is immutable after initialization and only holds function
// pointers.
unsafe impl Sync for OpsTable {}

static OPS: OpsTable = OpsTable(watchdog::Adapter::<WatchdogMin>::ops(
    <WatchdogMinModule as ModuleMetadata>::THIS_MODULE.as_ptr(),
));

struct WatchdogMinModule {
    _reg: Pin<KBox<watchdog::Registration<WatchdogMin>>>,
}

impl kernel::Module for WatchdogMinModule {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        let reg = watchdog::Registration::new(
            WatchdogMin,
            c"rust_wdog_min",
            (bindings::WDIOF_KEEPALIVEPING | bindings::WDIOF_MAGICCLOSE) as u32,
            0,
            core::ptr::null_mut(),
            30,
            &OPS.0,
        )?;
        let wdd = reg.raw();
        watchdog::register(wdd)?;
        Ok(Self { _reg: reg })
    }
}

impl Drop for WatchdogMinModule {
    fn drop(&mut self) {
        // SAFETY: The watchdog was registered in `init()` and `self` is still
        // alive here.
        unsafe { watchdog::unregister(self._reg.raw()) };
    }
}

kernel::module! {
    type: WatchdogMinModule,
    name: "rust_wdog_min",
    authors: ["Rust for Linux Contributors"],
    description: "Rust watchdog minimal sample",
    license: "GPL",
}
