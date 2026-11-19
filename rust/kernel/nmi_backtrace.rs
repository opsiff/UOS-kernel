// SPDX-License-Identifier: GPL-2.0-only

//! NMI backtrace support.
//!
//! The Rust halves of the generic implementation behind the arch
//! `arch_trigger_cpumask_backtrace()` entry point, i.e. the counterpart of
//! C's `lib/nmi_backtrace.c` (`nmi_trigger_cpumask_backtrace()` and
//! `nmi_cpu_backtrace()`).  With `CONFIG_RUST=y` the C file forwards those
//! two entry points to [`nmi_trigger_cpumask_backtrace_rs()`] and
//! [`nmi_cpu_backtrace_rs()`]; the arch raise functions and the
//! `trigger_*_backtrace()` inlines in `include/linux/nmi.h` are unchanged.
//!
//! `cpumask_backtrace()` (the only exported symbol, `EXPORT_SYMBOL_GPL`)
//! and the `backtrace_idle` module parameter stay in `lib/nmi_backtrace.c`:
//! the kernel crate cannot declare module parameters, so the C forwarder
//! passes `READ_ONCE(backtrace_idle)` to [`nmi_cpu_backtrace_rs()`] as an
//! argument.  The exported symbol and the sysfs parameter surface are
//! therefore identical in both states.
//!
//! Note that kernel-crate messages carry the `rust_kernel:` prefix (see
//! `print::call_printk`), while the C implementation prints without a
//! `pr_fmt` prefix; the message bodies are identical but the RUST=y state
//! adds the prefix (recorded deviation, see review/nmi_backtrace-fix1.md).
//!
//! # Removal path
//!
//! `lib/nmi_backtrace.c` stays as the permanent C ABI: it owns the
//! `EXPORT_SYMBOL_GPL(cpumask_backtrace)` export and the `backtrace_idle`
//! parameter.  Removing the C file would require moving the export and the
//! parameter into Rust and routing the eight arch
//! `arch_trigger_cpumask_backtrace()` implementations through a Rust entry
//! point, which is not planned.

use core::ffi::{c_int, c_ulong};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::{
    bindings,
    cpu::{nr_cpu_ids, CpuId},
    fmt::{self, Formatter, Write},
    pr_info, pr_warn,
};

/// Seconds to wait for all CPUs to do the backtrace, C's `NMI_BT_TIMEOUT_SEC`.
const NMI_BT_TIMEOUT_SEC: i32 = 10;

/// Number of `unsigned long`s needed for `NR_CPUS` bits, i.e. C's
/// `BITS_TO_LONGS(NR_CPUS)` (exposed through the `RUST_CONST_HELPER` of
/// the same name in `bindings_helper.h`, which bindgen renames by stripping
/// the prefix).
const BACKTRACE_MASK_LONGS: usize = bindings::BITS_TO_LONGS_NR_CPUS as usize;

/// The backtrace mask, mirroring C's
/// `static DECLARE_BITMAP(backtrace_mask, NR_CPUS) __read_mostly`.
///
/// Accessed exclusively through raw pointers: the arch raise callback and the
/// NMI path clear bits from other CPUs concurrently with this CPU's reads and
/// writes, so no `&`/`&mut` references to this static are ever formed (the
/// C `to_cpumask()` cast is the same pointer reinterpretation).
static BACKTRACE_MASK: [c_ulong; BACKTRACE_MASK_LONGS] = [0; BACKTRACE_MASK_LONGS];

/// C's `static unsigned long backtrace_flag`.  Only bit 0 is used, so an
/// `AtomicBool` with acquire/release matches `test_and_set_bit(0, ...)` and
/// `clear_bit_unlock(0, ...)`.
static BACKTRACE_FLAG: AtomicBool = AtomicBool::new(false);

/// Returns a pointer to [`BACKTRACE_MASK`] as a `struct cpumask`.
fn backtrace_mask_ptr() -> *mut bindings::cpumask {
    BACKTRACE_MASK.as_ptr().cast_mut().cast()
}

/// Writes the set bits in `0..nr_bits` as C's `%*pbl` does: comma-separated
/// ranges, e.g. `0-3,7,12-15` (`bitmap_list_string()` semantics).
pub(crate) fn write_bit_ranges(
    w: &mut dyn Write,
    nr_bits: u32,
    test: impl Fn(u32) -> bool,
) -> fmt::Result {
    let mut first = true;
    let mut cpu = 0;
    while cpu < nr_bits {
        if !test(cpu) {
            cpu += 1;
            continue;
        }
        let start = cpu;
        while cpu + 1 < nr_bits && test(cpu + 1) {
            cpu += 1;
        }
        if !first {
            w.write_char(',')?;
        }
        first = false;
        write_decimal(w, start)?;
        if cpu != start {
            w.write_char('-')?;
            write_decimal(w, cpu)?;
        }
        cpu += 1;
    }
    Ok(())
}

/// Writes `value` in decimal.
fn write_decimal(w: &mut dyn Write, mut value: u32) -> fmt::Result {
    let mut buf = [0u8; 10];
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    // SAFETY: `buf[pos..]` contains ASCII digits only.
    w.write_str(unsafe { core::str::from_utf8_unchecked(&buf[pos..]) })
}

/// Renders the cpumask behind a raw pointer the way C's `%*pbl` does (see
/// [`write_bit_ranges`]).  The pointer is only read through the same C
/// helper C uses, no reference is formed.
struct CpumaskList(*mut bindings::cpumask);

impl fmt::Display for CpumaskList {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write_bit_ranges(f, nr_cpu_ids(), |cpu| {
            // SAFETY: `cpu` only takes values below `nr_cpu_ids()`, which
            // is the number of bits the mask stores; the pointer behind
            // `self.0` is the static `BACKTRACE_MASK` (see the call sites).
            unsafe { bindings::cpumask_test_cpu(cpu as i32, self.0) }
        })
    }
}

/// Renders an instruction pointer like C's `%pS`: symbol and offset with
/// kallsyms, the raw address otherwise.
struct SymbolAddress(usize);

impl fmt::Display for SymbolAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        #[cfg(CONFIG_KALLSYMS)]
        {
            let mut buf = [0u8; bindings::NMI_SYM_BUF_LEN as usize];

            // SAFETY: `buf` is a valid writable buffer of
            // `KSYM_SYMBOL_LEN` bytes (exposed through the
            // `RUST_CONST_HELPER` `NMI_SYM_BUF_LEN`); `sprint_symbol()`
            // writes a NUL-terminated string of at most that length and
            // returns its length, or a negative value on failure.
            let len = unsafe { bindings::sprint_symbol(buf.as_mut_ptr().cast(), self.0) };
            let len = core::cmp::min(core::cmp::max(len, 0) as usize, buf.len());

            // SAFETY: `sprint_symbol()` writes ASCII into `buf[..len]`.
            f.write_str(unsafe { core::str::from_utf8_unchecked(&buf[..len]) })
        }
        #[cfg(not(CONFIG_KALLSYMS))]
        {
            // Matches C's `%pS` fallback `0x%px`: `special_hex_number()`
            // prints "0x" plus 2 * sizeof(void *) zero-padded hex digits.
            // Inlined here so that nothing is left dead under CONFIG_KALLSYMS.
            f.write_str("0x")?;
            const WIDTH: usize = 2 * core::mem::size_of::<usize>();
            let mut buf = [b'0'; WIDTH];
            let mut value = self.0;
            let mut pos = WIDTH;
            loop {
                pos -= 1;
                buf[pos] = b"0123456789abcdef"[value & 0xf];
                value >>= 4;
                if value == 0 {
                    break;
                }
            }
            // SAFETY: `buf` contains ASCII hex digits only.
            f.write_str(unsafe { core::str::from_utf8_unchecked(&buf) })
        }
    }
}

/// nmi_trigger_cpumask_backtrace(), C ABI entry point.
///
/// # Safety
///
/// `mask` must point to a valid `struct cpumask` for the duration of the
/// call.  `raise` must be a valid arch-provided function that sends the
/// backtrace IPI and reads or clears bits of the mask pointer it receives;
/// as in C it must not be `NULL`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nmi_trigger_cpumask_backtrace_rs(
    mask: *const bindings::cpumask,
    exclude_cpu: c_int,
    raise: unsafe extern "C" fn(*mut bindings::cpumask),
) {
    // SAFETY: `get_cpu()` returns the current CPU's ID and disables
    // preemption for the duration of this call; the matching `put_cpu()`
    // below restores it, exactly like the C implementation.
    let this_cpu = unsafe { bindings::get_cpu() };

    // `test_and_set_bit(0, &backtrace_flag)` equivalent: if another
    // trigger_all_cpu_backtrace() is in progress, don't output double cpu
    // dump infos.
    if BACKTRACE_FLAG
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        // SAFETY: Paired with `get_cpu()` above.
        unsafe { bindings::put_cpu() };
        return;
    }

    // The mask is only ever touched through raw pointers, exactly like C:
    // the arch raise callback clears bits from other CPUs concurrently, so
    // forming `&`/`&mut` references to the static would be aliasing UB.
    let raw = backtrace_mask_ptr();

    // SAFETY: `raw` points to the static `BACKTRACE_MASK` whose layout
    // matches `struct cpumask`; `mask` is the valid cpumask the C caller
    // passed.  `cpumask_copy()` writes `large_cpumask_bits` bits, the
    // same operation C's `cpumask_copy(to_cpumask(backtrace_mask), mask)`
    // performs.
    unsafe { bindings::cpumask_copy(raw, mask) };

    if exclude_cpu != -1 {
        // SAFETY: Mirrors C's `cpumask_clear_cpu(exclude_cpu, ...)`: the int
        // passes through to the same guarded atomic bit operation.
        unsafe { bindings::cpumask_clear_cpu(exclude_cpu, raw) };
    }

    // SAFETY: `raw` points to the static mask; `this_cpu` comes from
    // `get_cpu()` and is a valid CPU ID.
    if unsafe { bindings::cpumask_test_cpu(this_cpu as i32, raw) } {
        // C calls `nmi_cpu_backtrace(NULL)` here; with `regs == NULL` the
        // `backtrace_idle` value is never consulted.
        // SAFETY: `regs == NULL` is the documented C call.
        unsafe { nmi_cpu_backtrace_rs(core::ptr::null_mut(), false) };
    }

    // SAFETY: `raw` points to the static mask.
    if !unsafe { bindings::cpumask_empty(raw) } {
        pr_info!(
            "Sending NMI from CPU {} to CPUs {}:\n",
            this_cpu,
            CpumaskList(raw),
        );

        // SAFETY: `raw` points to the static `BACKTRACE_MASK` and is a
        // valid cpumask.
        #[cfg(CONFIG_NMI_CHECK_CPU)]
        unsafe {
            bindings::nmi_backtrace_stall_snap(raw)
        };

        // SAFETY: `raise` is the valid arch callback, see the safety
        // requirements of this function.
        unsafe { raise(raw) };
    }

    // Wait for up to NMI_BT_TIMEOUT_SEC seconds for all CPUs to do the
    // backtrace.
    for _ in 0..NMI_BT_TIMEOUT_SEC * 1000 {
        // SAFETY: `raw` points to the static mask.
        if unsafe { bindings::cpumask_empty(raw) } {
            break;
        }
        // SAFETY: `mdelay()` is callable in any context.
        unsafe { bindings::mdelay(1) };

        // SAFETY: `touch_softlockup_watchdog()` is callable in any context;
        // with `CONFIG_SOFTLOCKUP_DETECTOR=n` the C header replaces it with
        // an empty inline, which this cfg reproduces.
        #[cfg(CONFIG_SOFTLOCKUP_DETECTOR)]
        unsafe {
            bindings::touch_softlockup_watchdog()
        };
    }

    // SAFETY: `raw` points to the static mask.
    if !unsafe { bindings::cpumask_empty(raw) } {
        pr_warn!(
            "After {} seconds, these CPUS still haven't responded to the NMI: {}\n",
            NMI_BT_TIMEOUT_SEC,
            CpumaskList(raw),
        );

        // SAFETY: See the stall_snap call above.
        #[cfg(CONFIG_NMI_CHECK_CPU)]
        unsafe {
            bindings::nmi_backtrace_stall_check(raw)
        };
    }

    // SAFETY: `printk_trigger_flush()` is callable in any context; with
    // `CONFIG_PRINTK=n` the C header replaces it with an empty inline, which
    // this cfg reproduces.
    #[cfg(CONFIG_PRINTK)]
    unsafe {
        bindings::printk_trigger_flush()
    };

    // `clear_bit_unlock(0, &backtrace_flag)` equivalent.
    BACKTRACE_FLAG.store(false, Ordering::Release);

    // SAFETY: Paired with `get_cpu()` above.
    unsafe { bindings::put_cpu() };
}

/// nmi_cpu_backtrace(), C ABI entry point.
///
/// `backtrace_idle` is the value the C forwarder read through
/// `READ_ONCE(backtrace_idle)` just before forwarding; the parameter itself
/// stays C-owned (see the module documentation).
///
/// # Safety
///
/// `regs` must be `NULL` or point to valid register state, exactly as for
/// the C function.  May run in NMI context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nmi_cpu_backtrace_rs(
    regs: *mut bindings::pt_regs,
    backtrace_idle: bool,
) -> bool {
    let cpu = CpuId::current();
    let cpu_i32 = i32::from(cpu);

    // The mask is only ever touched through raw pointers (see
    // `nmi_trigger_cpumask_backtrace_rs`); this function runs concurrently
    // on other CPUs clearing their own bits.
    let raw = backtrace_mask_ptr();

    // SAFETY: `raw` points to the static mask; `cpu` is a valid CPU ID.
    if unsafe { bindings::cpumask_test_cpu(cpu_i32, raw) } {
        let mut flags: usize = 0;

        // SAFETY: `flags` is valid `unsigned long` storage for the irqsave
        // state, exactly as in C.
        unsafe { bindings::printk_cpu_sync_get_irqsave(&mut flags) };

        // C: `!READ_ONCE(backtrace_idle) && regs && cpu_in_idle(instruction_pointer(regs))`
        let skip = !backtrace_idle
            && !regs.is_null()
            // SAFETY: `regs` is non-null here (short-circuit above), and the
            // arch caller passes valid register state.
            && unsafe { bindings::regs_in_idle(regs) };

        if skip {
            // SAFETY: `regs` is non-null (see above).
            let pc: usize = unsafe { bindings::instruction_pointer(regs) };
            pr_warn!(
                "NMI backtrace for cpu {} skipped: idling at {}\n",
                cpu.as_u32(),
                SymbolAddress(pc),
            );
        } else {
            pr_warn!("NMI backtrace for cpu {}\n", cpu.as_u32());

            if regs.is_null() {
                // SAFETY: `dump_stack()` is callable in any context; with
                // `CONFIG_PRINTK=n` the C header replaces it with an empty
                // inline, which this cfg reproduces.
                #[cfg(CONFIG_PRINTK)]
                unsafe {
                    bindings::dump_stack()
                };
            } else {
                // SAFETY: `regs` is non-null and valid (see above); the arch
                // `show_regs()` only reads from it.
                unsafe { bindings::show_regs(regs) };
            }
        }

        // SAFETY: Paired with the irqsave above.
        unsafe { bindings::printk_cpu_sync_put_irqrestore(flags) };

        // SAFETY: `raw` points to the static mask; `cpu_i32` is a valid
        // CPU ID.  This is C's `cpumask_clear_cpu()`, the atomic
        // `clear_bit()` (not the non-atomic `__cpumask_clear_cpu()` the
        // `Cpumask::clear` abstraction maps to), because other CPUs clear
        // their bits of the same mask concurrently.
        unsafe { bindings::cpumask_clear_cpu(cpu_i32, raw) };
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Capture<'a>(&'a mut [u8], usize);

    impl Write for Capture<'_> {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let end = core::cmp::min(self.0.len(), self.1 + s.len());
            self.0[self.1..end].copy_from_slice(&s.as_bytes()[..end - self.1]);
            self.1 = end;
            Ok(())
        }
    }

    fn format_ranges(bits: &[bool]) -> Vec<u8> {
        let mut buf = [0u8; 128];
        let len = {
            let mut w = Capture(&mut buf, 0);
            write_bit_ranges(&mut w, bits.len() as u32, |cpu| bits[cpu as usize]).unwrap();
            w.1
        };
        buf[..len].to_vec()
    }

    #[test]
    fn ranges_empty() {
        assert_eq!(format_ranges(&[]), b"");
    }

    #[test]
    fn ranges_single_bit() {
        assert_eq!(format_ranges(&[false, false, false, true]), b"3");
    }

    #[test]
    fn ranges_one_run() {
        assert_eq!(format_ranges(&[true, true, true]), b"0-2");
    }

    #[test]
    fn ranges_mixed() {
        assert_eq!(
            format_ranges(&[true, true, true, false, false, true, false, true, true]),
            b"0-2,5,7-8",
        );
    }

    #[test]
    fn ranges_alternating() {
        assert_eq!(format_ranges(&[true, false, true]), b"0,2");
    }

    #[test]
    fn ranges_all_set() {
        assert_eq!(format_ranges(&[true; 64]), b"0-63");
    }

    #[test]
    fn ranges_tail_run() {
        assert_eq!(format_ranges(&[false, false, true, true]), b"2-3");
    }

    #[test]
    fn writers() {
        let mut buf = [0u8; 48];
        let len = {
            let mut w = Capture(&mut buf, 0);
            write_decimal(&mut w, 0).unwrap();
            write_decimal(&mut w, 4096).unwrap();
            fmt::Write::write_fmt(&mut w, format_args!("{}", SymbolAddress(0x1af))).unwrap();
            w.1
        };
        assert_eq!(&buf[..len], b"040960x00000000000001af");
    }
}
