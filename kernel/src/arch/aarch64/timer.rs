use crate::memory::dma::faults;
use aarch64_cpu::asm::barrier::{SY, isb};
use core::arch::asm;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::time::Duration;
use crate::platform::{CpuPlatform, MAX_CPUS, TimerPlatform};
use crate::util::KERNEL_INITIALIZED;
use kernel_types::irq::{IrqHandleRef, IrqFrame};
use super::platform::Aarch64Platform;

const NANOS_PER_SECOND: u128 = 1_000_000_000;
const TIMER_PERIOD_NS: u64 = 500_000;
const CNTV_CTL_ENABLE: u64 = 1 << 0;
const CNTV_CTL_IMASK: u64 = 1 << 1;

static COUNTER_FREQUENCY_HZ: AtomicU64 = AtomicU64::new(0);
static TIMER_TICKS: AtomicUsize = AtomicUsize::new(0);
static TIMER_TIME_SCHED: [AtomicUsize; MAX_CPUS] =
    [const { AtomicUsize::new(0) }; MAX_CPUS];
static PER_CORE_SWITCHES: [AtomicUsize; MAX_CPUS] =
    [const { AtomicUsize::new(0) }; MAX_CPUS];

fn counter_frequency_hz() -> u64 {
    let cached = COUNTER_FREQUENCY_HZ.load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    let frequency: u64;
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe {
        asm!("mrs {frequency}, cntfrq_el0", frequency = out(reg) frequency, options(nomem, nostack, preserves_flags));
    }
    assert!(frequency != 0);
    COUNTER_FREQUENCY_HZ.store(frequency, Ordering::Release);
    frequency
}

fn duration_ticks(time: Duration) -> u64 {
    let ticks = time
        .as_nanos()
        .saturating_mul(counter_frequency_hz() as u128)
        .saturating_add(NANOS_PER_SECOND - 1)
        / NANOS_PER_SECOND;
    ticks.min(u64::MAX as u128) as u64
}

fn program_period() {
    let ticks = duration_ticks(Duration::from_nanos(TIMER_PERIOD_NS)).max(1);
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe {
        asm!("msr cntv_tval_el0, {ticks}", ticks = in(reg) ticks, options(nomem, nostack, preserves_flags));
        asm!("msr cntv_ctl_el0, {control}", control = in(reg) CNTV_CTL_ENABLE, options(nomem, nostack, preserves_flags));
    }
    #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
    unsafe { isb(SY) };
}

#[cfg_attr(irq_check, irq::context)]
pub(crate) extern "C" fn timer_interrupt(
    _: u32,
    _: u32,
    _: &mut IrqFrame,
    _: IrqHandleRef<'_>,
    _: usize,
) -> bool {
    program_period();
    if !KERNEL_INITIALIZED.load(Ordering::Relaxed) {
        return true;
    }

    TIMER_TICKS.fetch_add(1, Ordering::Relaxed);
    faults::tick();
    Aarch64Platform::current_percpu()
        .timer_reschedule_pending
        .store(true, Ordering::Relaxed);
    true
}

impl TimerPlatform for Aarch64Platform {
    fn wait_duration(time: Duration) {
        let start = Self::cycle_counter();
        let ticks = duration_ticks(time);
        while Self::cycle_counter().wrapping_sub(start) < ticks {
            spin_loop();
        }
    }

    fn calibrate_boot_timer() {
        let _ = counter_frequency_hz();
    }

    fn init_periodic_timer() {
        unsafe {
            asm!("msr cntv_ctl_el0, {control}", control = in(reg) CNTV_CTL_IMASK, options(nomem, nostack, preserves_flags));
        }
        program_period();
    }

    fn cycle_counter() -> u64 {
        let value: u64;
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            asm!("mrs {value}, cntvct_el0", value = out(reg) value, options(nomem, nostack, preserves_flags));
        }
        value
    }

    fn ordered_cycle_counter() -> u64 {
        isb(SY);
        Self::cycle_counter()
    }

    fn cycle_counter_frequency_hz() -> u64 {
        counter_frequency_hz()
    }

    fn timer_tick_count() -> usize {
        TIMER_TICKS.load(Ordering::Relaxed)
    }

    fn record_timer_schedule(elapsed_ns: usize, switched: bool) {
        let cpu = Self::current_cpu_id();
        TIMER_TIME_SCHED[cpu].fetch_add(elapsed_ns, Ordering::Relaxed);
        if switched {
            PER_CORE_SWITCHES[cpu].fetch_add(1, Ordering::Relaxed);
        }
    }

    fn scheduler_time_ns(cpu_id: usize) -> u64 {
        TIMER_TIME_SCHED
            .get(cpu_id)
            .map(|value| value.load(Ordering::SeqCst) as u64)
            .unwrap_or(0)
    }

    fn context_switch_count(cpu_id: usize) -> u64 {
        PER_CORE_SWITCHES
            .get(cpu_id)
            .map(|value| value.load(Ordering::SeqCst) as u64)
            .unwrap_or(0)
    }
}
