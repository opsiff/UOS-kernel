// SPDX-License-Identifier: GPL-2.0

//! Rust version of the Intel TCO watchdog driver.
//!
//! Counterpart of [`drivers/watchdog/iTCO_wdt.c`](srctree/drivers/watchdog/iTCO_wdt.c).

use core::{ffi::c_void, ptr};

use kernel::{
    bindings,
    device::Core,
    error::{from_err_ptr, to_result},
    macros::vtable,
    platform,
    prelude::*,
    watchdog, ModuleMetadata,
};

const DRV_NAME: &core::ffi::CStr = c"iTCO_wdt";
const WATCHDOG_TIMEOUT: u32 = 30;

// Defaults of the C driver module parameters (iTCO_wdt.c: heartbeat,
// nowayout, turn_SMI_watchdog_clear_off). The Rust driver does not expose
// module parameters yet.
const HEARTBEAT: u32 = 30;
const TURN_SMI_WATCHDOG_CLEAR_OFF: u32 = 1;
const NOWAYOUT: bool = cfg!(CONFIG_WATCHDOG_NOWAYOUT);

// Register offsets and bit definitions, all from
// include/linux/platform_data/itco_wdt_regs.h. The plain integer macros are
// evaluated by bindgen directly; the BIT() based ones come from the
// RUST_CONST_HELPER_* lines in rust/bindings/bindings_helper.h.
const TCO_RLD: u32 = bindings::TCO_RLD_OFF;
const TCO_V1_TMR: u32 = bindings::TCO_V1_TMR_OFF;
const TCO1_STS: u32 = bindings::TCO1_STS_OFF;
const TCO2_STS: u32 = bindings::TCO2_STS_OFF;
const TCO1_CNT: u32 = bindings::TCO1_CNT_OFF;
const TCO_V2_TMR: u32 = bindings::TCO_V2_TMR_OFF;

const NMI_NOW: u16 = bindings::TCO_NMI_NOW as u16;
const TCO1_CNT_NO_REBOOT: u16 = bindings::TCO1_CNT_NO_REBOOT as u16;
const TCO1_CNT_HALT: u16 = bindings::TCO1_CNT_HALT as u16;
const TCO1_STS_TIMEOUT: u16 = bindings::TCO1_STS_TIMEOUT as u16;
const TCO2_STS_SECOND_TO: u16 = bindings::TCO2_STS_SECOND_TO as u16;
const TCO2_STS_BOOT: u16 = bindings::TCO2_STS_BOOT as u16;
const TMR_V2_MASK: u32 = bindings::TCO_TMR_V2_MASK;
const TMR_V2_KEEP: u16 = bindings::TCO_TMR_V2_KEEP as u16;
const TMR_V1_MASK: u32 = bindings::TCO_TMR_V1_MASK;
const TMR_V1_KEEP: u8 = bindings::TCO_TMR_V1_KEEP as u8;
const SMI_EN_TCO_EN: u32 = bindings::TCO_SMI_EN_TCO_EN;
const STS_V3_CLEAR: u32 = bindings::TCO1_STS_V3_CLEAR;

/// Driver private data.
#[repr(C)]
struct ITcoWdt {
    version: u32,
    tco_base: u64,
    smi_base: u64,
    gcs_pmc: *mut c_void,
    pmc: *mut bindings::intel_pmc_dev,
}

#[cfg(target_arch = "x86_64")]
mod io {
    use core::arch::asm;

    #[inline]
    pub(crate) unsafe fn outb(value: u8, port: u16) {
        // SAFETY: The caller guarantees that the port belongs to this device.
        unsafe {
            asm!(
                "out dx, al",
                in("dx") port,
                in("al") value,
                options(nomem, nostack, preserves_flags),
            )
        };
    }

    #[inline]
    pub(crate) unsafe fn outw(value: u16, port: u16) {
        // SAFETY: The caller guarantees that the port belongs to this device.
        unsafe {
            asm!(
                "out dx, ax",
                in("dx") port,
                in("ax") value,
                options(nomem, nostack, preserves_flags),
            )
        };
    }

    #[inline]
    pub(crate) unsafe fn outl(value: u32, port: u16) {
        // SAFETY: The caller guarantees that the port belongs to this device.
        unsafe {
            asm!(
                "out dx, eax",
                in("dx") port,
                in("eax") value,
                options(nomem, nostack, preserves_flags),
            )
        };
    }

    #[inline]
    pub(crate) unsafe fn inb(port: u16) -> u8 {
        let value: u8;
        // SAFETY: The caller guarantees that the port belongs to this device.
        unsafe {
            asm!(
                "in al, dx",
                in("dx") port,
                out("al") value,
                options(nomem, nostack, preserves_flags),
            )
        };
        value
    }

    #[inline]
    pub(crate) unsafe fn inw(port: u16) -> u16 {
        let value: u16;
        // SAFETY: The caller guarantees that the port belongs to this device.
        unsafe {
            asm!(
                "in ax, dx",
                in("dx") port,
                out("ax") value,
                options(nomem, nostack, preserves_flags),
            )
        };
        value
    }

    #[inline]
    pub(crate) unsafe fn inl(port: u16) -> u32 {
        let value: u32;
        // SAFETY: The caller guarantees that the port belongs to this device.
        unsafe {
            asm!(
                "in eax, dx",
                in("dx") port,
                out("eax") value,
                options(nomem, nostack, preserves_flags),
            )
        };
        value
    }
}

use io::{inb, inl, inw, outb, outl, outw};

impl ITcoWdt {
    fn tco(&self, offset: u32) -> u16 {
        (self.tco_base + u64::from(offset)) as u16
    }

    fn seconds_to_ticks(&self, secs: u32) -> u32 {
        if self.version == 3 {
            secs
        } else {
            (secs * 10) / 6
        }
    }

    fn ticks_to_seconds(&self, ticks: u32) -> u32 {
        if self.version == 3 {
            ticks
        } else {
            (ticks * 6) / 10
        }
    }

    fn no_reboot_bit(&self) -> u32 {
        match self.version {
            3 | 5 => bindings::TCO_NO_REBOOT_BIT_V5,
            2 => bindings::TCO_NO_REBOOT_BIT_V2,
            _ => bindings::TCO_NO_REBOOT_BIT_DEF,
        }
    }

    unsafe fn update_no_reboot_bit(&self, set: bool) -> Result {
        // TCO v0 has no NO_REBOOT handling; the C driver treats it as a no-op.
        if self.version == 0 {
            return Ok(());
        }

        if !self.pmc.is_null() {
            let bits = bindings::PMC_CFG_NO_REBOOT_EN;
            let value = if set { bits } else { 0 };
            // SAFETY: pmc points to a live intel_pmc_dev taken from the parent device.
            return to_result(unsafe {
                bindings::intel_pmc_gcr_update(self.pmc, bindings::PMC_GCR_PMC_CFG_REG, bits, value)
            });
        }

        if self.version >= 6 {
            // SAFETY: TCO1_CNT belongs to this device.
            let mut val = unsafe { inw(self.tco(TCO1_CNT)) } & !NMI_NOW;
            if set {
                val |= TCO1_CNT_NO_REBOOT;
            } else {
                val &= !TCO1_CNT_NO_REBOOT;
            }
            // SAFETY: See above.
            unsafe { outw(val, self.tco(TCO1_CNT)) };
            // SAFETY: See above.
            let new = unsafe { inw(self.tco(TCO1_CNT)) } & !NMI_NOW;
            return if val == new { Ok(()) } else { Err(EIO) };
        }

        if !self.gcs_pmc.is_null() {
            // SAFETY: gcs_pmc points to the mapped GCS/PMC register.
            let mut val = unsafe { ptr::read_volatile(self.gcs_pmc.cast::<u32>()) };
            if set {
                val |= self.no_reboot_bit();
            } else {
                val &= !self.no_reboot_bit();
            }
            // SAFETY: See above.
            unsafe { ptr::write_volatile(self.gcs_pmc.cast::<u32>(), val) };
            // SAFETY: See above.
            let new = unsafe { ptr::read_volatile(self.gcs_pmc.cast::<u32>()) };
            return if val == new { Ok(()) } else { Err(EIO) };
        }

        Err(ENODEV)
    }

    unsafe fn is_running(&self) -> bool {
        // SAFETY: TCO1_CNT belongs to this device.
        let val = unsafe { inw(self.tco(TCO1_CNT)) };
        val & TCO1_CNT_HALT == 0
    }
}

#[vtable]
impl watchdog::Ops for ITcoWdt {
    fn start(&mut self) -> Result {
        // SAFETY: All register accesses below belong to this device.
        unsafe {
            self.update_no_reboot_bit(false)?;

            if self.version >= 2 {
                outw(0x01, self.tco(TCO_RLD));
            } else if self.version == 1 {
                outb(0x01, self.tco(TCO_RLD));
            }

            let mut val = inw(self.tco(TCO1_CNT));
            val &= !TCO1_CNT_HALT;
            outw(val, self.tco(TCO1_CNT));
            val = inw(self.tco(TCO1_CNT));

            if val & TCO1_CNT_HALT != 0 {
                return Err(EPERM);
            }
        }
        Ok(())
    }

    fn stop(&mut self) -> Result {
        // SAFETY: All register accesses below belong to this device.
        unsafe {
            let mut val = inw(self.tco(TCO1_CNT));
            val |= TCO1_CNT_HALT;
            outw(val, self.tco(TCO1_CNT));
            val = inw(self.tco(TCO1_CNT));

            let _ = self.update_no_reboot_bit(true);

            if val & TCO1_CNT_HALT == 0 {
                return Err(EPERM);
            }
        }
        Ok(())
    }

    fn ping(&mut self) -> Result {
        // SAFETY: All register accesses below belong to this device.
        unsafe {
            if self.version >= 2 {
                outw(0x01, self.tco(TCO_RLD));
            } else if self.version == 1 {
                outw(TCO1_STS_TIMEOUT, self.tco(TCO1_STS));
                outb(0x01, self.tco(TCO_RLD));
            }
        }
        Ok(())
    }

    fn set_timeout(&mut self, timeout: u32) -> Result {
        let mut tmrval = self.seconds_to_ticks(timeout);

        if self.version == 1 {
            tmrval /= 2;
        }

        if tmrval < 0x04 {
            return Err(EINVAL);
        }
        if (self.version >= 2 && tmrval > TMR_V2_MASK)
            || (self.version == 1 && tmrval > TMR_V1_MASK)
        {
            return Err(EINVAL);
        }

        // SAFETY: All register accesses below belong to this device.
        unsafe {
            if self.version >= 2 {
                let mut val = inw(self.tco(TCO_V2_TMR));
                val &= TMR_V2_KEEP;
                val |= tmrval as u16;
                outw(val, self.tco(TCO_V2_TMR));
                val = inw(self.tco(TCO_V2_TMR));
                if u32::from(val & TMR_V2_MASK as u16) != tmrval {
                    return Err(EINVAL);
                }
            } else if self.version == 1 {
                let mut val = inb(self.tco(TCO_V1_TMR));
                val &= TMR_V1_KEEP;
                val |= (tmrval & 0xff) as u8;
                outb(val, self.tco(TCO_V1_TMR));
                val = inb(self.tco(TCO_V1_TMR));
                if u32::from(val & TMR_V1_MASK as u8) != tmrval {
                    return Err(EINVAL);
                }
            }
        }

        Ok(())
    }

    fn get_timeleft(&mut self) -> u32 {
        // SAFETY: All register accesses below belong to this device.
        unsafe {
            if self.version >= 2 {
                let val = inw(self.tco(TCO_RLD)) & 0x3ff;
                self.ticks_to_seconds(u32::from(val))
            } else if self.version == 1 {
                let mut val = inb(self.tco(TCO_RLD)) & 0x3f;
                if inw(self.tco(TCO1_STS)) & TCO1_STS_TIMEOUT == 0 {
                    val += inb(self.tco(TCO_V1_TMR)) & 0x3f;
                }
                self.ticks_to_seconds(u32::from(val))
            } else {
                0
            }
        }
    }
}

struct OpsTable(bindings::watchdog_ops);

// SAFETY: The table is immutable after initialization and only holds function
// pointers.
unsafe impl Sync for OpsTable {}

static OPS: OpsTable = OpsTable(watchdog::Adapter::<ITcoWdt>::ops(
    <ITcoWdtDriver as ModuleMetadata>::THIS_MODULE.as_ptr(),
));

struct ITcoWdtDriver {
    reg: Pin<KBox<watchdog::Registration<ITcoWdt>>>,
}

impl platform::Driver for ITcoWdtDriver {
    type IdInfo = ();
    type Data<'bound> = Self;

    fn probe<'bound>(
        pdev: &'bound platform::Device<Core<'_>>,
        _id: Option<&'bound ()>,
    ) -> impl PinInit<Self, Error> + 'bound {
        let dev = pdev.as_ref();
        // `platform::Device` is a transparent wrapper of `struct
        // platform_device`, so this cast recovers the raw C pointer.
        let raw_pdev = pdev as *const _ as *mut bindings::platform_device;
        // SAFETY: `raw_pdev` points at the live device being probed.
        let raw_dev = unsafe { ptr::addr_of_mut!((*raw_pdev).dev) };

        // SAFETY: `raw_dev` is the device we are probing.
        let pdata = unsafe { (*raw_dev).platform_data }.cast::<bindings::itco_wdt_platform_data>();
        if pdata.is_null() {
            return Err(ENODEV);
        }

        // SAFETY: `pdata` belongs to this platform device.
        let version = unsafe { (*pdata).version };
        // SAFETY: See above.
        let use_pmc = unsafe { (*pdata).no_reboot_use_pmc };

        if version == 1 {
            dev_err!(
                dev,
                "TCO v1 (PCI config space NO_REBOOT) is not supported\n"
            );
            return Err(ENODEV);
        }

        // SAFETY: `raw_pdev` is valid.
        let tco_res = unsafe {
            bindings::platform_get_resource(
                raw_pdev,
                bindings::IORESOURCE_IO,
                bindings::ICH_RES_IO_TCO,
            )
        };
        if tco_res.is_null() {
            return Err(ENODEV);
        }

        // SAFETY: `tco_res` is a valid resource.
        let (tco_start, tco_len) =
            unsafe { ((*tco_res).start, (*tco_res).end - (*tco_res).start + 1) };
        // SAFETY: The region belongs to this device and `name` is a valid string.
        if unsafe {
            bindings::__devm_request_region(
                raw_dev,
                ptr::addr_of_mut!(bindings::ioport_resource),
                tco_start,
                tco_len,
                (*raw_pdev).name,
            )
        }
        .is_null()
        {
            dev_err!(dev, "TCO I/O region already in use\n");
            return Err(EBUSY);
        }

        // SAFETY: See above.
        let smi_res = unsafe {
            bindings::platform_get_resource(
                raw_pdev,
                bindings::IORESOURCE_IO,
                bindings::ICH_RES_IO_SMI,
            )
        };
        let mut smi_base = 0;
        if smi_res.is_null() {
            if TURN_SMI_WATCHDOG_CLEAR_OFF >= version {
                dev_err!(dev, "SMI I/O resource is missing\n");
                return Err(ENODEV);
            }
        } else {
            // SAFETY: `smi_res` is a valid resource.
            let (start, len) = unsafe { ((*smi_res).start, (*smi_res).end - (*smi_res).start + 1) };
            // SAFETY: The region belongs to this device.
            if unsafe {
                bindings::__devm_request_region(
                    raw_dev,
                    ptr::addr_of_mut!(bindings::ioport_resource),
                    start,
                    len,
                    (*raw_pdev).name,
                )
            }
            .is_null()
            {
                dev_err!(dev, "SMI I/O region already in use\n");
                return Err(EBUSY);
            }
            smi_base = start;
        }

        let pmc = if use_pmc {
            // SAFETY: The parent device is the PMC platform device and is alive
            // while we probe.
            let parent = unsafe { (*raw_dev).parent };
            if parent.is_null() {
                return Err(ENODEV);
            }
            // SAFETY: The parent device is alive while we probe.
            unsafe { bindings::dev_get_drvdata(parent) }.cast::<bindings::intel_pmc_dev>()
        } else {
            ptr::null_mut()
        };

        if use_pmc && pmc.is_null() {
            return Err(EPROBE_DEFER);
        }

        let mut data = ITcoWdt {
            version,
            tco_base: tco_start,
            smi_base,
            gcs_pmc: ptr::null_mut(),
            pmc,
        };

        if version >= 2 && version < 6 && !use_pmc {
            data.gcs_pmc = from_err_ptr(unsafe {
                bindings::devm_platform_ioremap_resource(raw_pdev, bindings::ICH_RES_MEM_GCS_PMC)
            })?;
        }

        // SAFETY: All register accesses below belong to this device.
        unsafe {
            if data.update_no_reboot_bit(false).is_err() {
                dev_info!(dev, "unable to reset NO_REBOOT flag, device disabled\n");
                return Err(ENODEV);
            }

            // Keep the TCO from only raising SMI instead of resetting, iTCO_wdt.c.
            if !smi_res.is_null() && TURN_SMI_WATCHDOG_CLEAR_OFF >= version {
                let port = data.smi_base as u16;
                let val = inl(port) & !SMI_EN_TCO_EN;
                outl(val, port);
            }

            match version {
                3 => outl(STS_V3_CLEAR, data.tco(TCO1_STS)),
                4..=6 => {
                    outw(TCO1_STS_TIMEOUT, data.tco(TCO1_STS));
                    outw(TCO2_STS_SECOND_TO, data.tco(TCO2_STS));
                }
                _ => {
                    outw(TCO1_STS_TIMEOUT, data.tco(TCO1_STS));
                    outw(TCO2_STS_SECOND_TO, data.tco(TCO2_STS));
                    outw(TCO2_STS_BOOT, data.tco(TCO2_STS));
                }
            }
        }

        // SAFETY: Registers belong to this device and the data is fully set up.
        let running = unsafe { data.is_running() };
        if !running {
            // Keep the watchdog from rebooting later while it is not started by
            // us. SAFETY: See above.
            unsafe {
                let _ = data.update_no_reboot_bit(true);
            }
        }

        // Reject an out of range heartbeat the same way the C driver does.
        if watchdog::Ops::set_timeout(&mut data, HEARTBEAT).is_err() {
            watchdog::Ops::set_timeout(&mut data, WATCHDOG_TIMEOUT)?;
        }

        let options = (bindings::WDIOF_SETTIMEOUT
            | bindings::WDIOF_KEEPALIVEPING
            | bindings::WDIOF_MAGICCLOSE) as u32;

        let reg = watchdog::Registration::new(
            data, DRV_NAME, options, version, raw_dev, HEARTBEAT, &OPS.0,
        )?;

        let wdd = reg.raw();

        // SAFETY: `wdd` belongs to `reg`, which outlives this probe.
        unsafe {
            watchdog::set_nowayout(wdd, NOWAYOUT);
            watchdog::stop_on_reboot(wdd);
            watchdog::stop_on_unregister(wdd);
        }

        if running {
            // SAFETY: The device belongs to `reg`, which is still alive.
            unsafe { watchdog::set_hw_running(wdd) };
        }

        watchdog::register(wdd)?;

        dev_info!(
            dev,
            "initialized. heartbeat={} sec (nowayout={}, version={})\n",
            HEARTBEAT,
            NOWAYOUT,
            version
        );

        Ok(Self { reg })
    }
}

impl Drop for ITcoWdtDriver {
    fn drop(&mut self) {
        // SAFETY: The watchdog was registered in `probe()` and the data is still
        // alive here.
        unsafe { watchdog::unregister(self.reg.raw()) };
    }
}

kernel::module_platform_driver! {
    type: ITcoWdtDriver,
    name: "iTCO_wdt",
    authors: ["Wentao Guan"],
    description: "Intel TCO WatchDog Timer Driver (Rust)",
    license: "GPL",
    alias: ["platform:iTCO_wdt"],
}
