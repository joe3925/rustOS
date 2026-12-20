use crate::memory::dma::faults;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use crate::platform::{ActivePlatform, CpuPlatform};
use crate::scheduling::state::State;
use crate::structs::per_cpu_vec::PerCpuVec;
use crate::util::KERNEL_INITIALIZED;
use kernel_types::irq::{IrqHandleRef, IrqFrame};
use super::super::timer::APIC_TICKS_PER_NS;
#[cfg(feature = "kernel-bench")]
use core::hint::spin_loop;
#[cfg(feature = "kernel-bench")]
use core::ptr::null_mut;
#[cfg(feature = "kernel-bench")]
use crate::benchmarking::bench_submit_interrupt_sample_current_core;
#[cfg(feature = "kernel-bench")]
use super::super::benchmarking::scheduler_wake::TRIGGER;
#[cfg(feature = "kernel-bench")]
use crate::idt::interrupt_impl::InterruptGuard;
#[cfg(feature = "kernel-bench")]
use crate::platform::{InterruptPlatform, TimerPlatform};
#[cfg(feature = "kernel-bench")]
use crate::scheduling::scheduler::scheduler;
#[cfg(feature = "kernel-bench")]
use super::super::cpu::{current_cpu_id, current_is_in_interrupt};

pub static TIMER: AtomicUsize = AtomicUsize::new(0);

pub static NUM_CORES: AtomicUsize = AtomicUsize::new(1);

pub static TIMER_TIME_SCHED: PerCpuVec<AtomicUsize> = PerCpuVec::new();
pub static PER_CORE_SWITCHES: PerCpuVec<AtomicUsize> = PerCpuVec::new();

#[cfg_attr(irq_check, irq::context)]
pub(crate) extern "C" fn timer_interrupt(
    _: u32,
    _: u32,
    _: &mut IrqFrame,
    _: IrqHandleRef<'_>,
    _: usize,
) -> bool {
    if !KERNEL_INITIALIZED.load(Ordering::Relaxed) {
        return true;
    }
    TIMER.fetch_add(1, Ordering::Relaxed);
    faults::tick();
    ActivePlatform::current_percpu()
        .timer_reschedule_pending
        .store(true, Ordering::Relaxed);
    true
}

#[cfg_attr(irq_check, irq::context)]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn sample_timer_interrupt(state: *mut State) {
    #[cfg(feature = "kernel-bench")]
    {
        if !KERNEL_INITIALIZED.load(Ordering::Relaxed) || current_is_in_interrupt() {
            return;
        }

        let _guard = InterruptGuard::for_irq();
        #[cfg(feature = "kernel-bench")]
        {
            let pointer = TRIGGER.load(Ordering::Acquire);
            if current_cpu_id() == 0 && !pointer.is_null() {
                let sample = unsafe { &*pointer };
                if ActivePlatform::ordered_cycle_counter()
                    >= sample.deadline.load(Ordering::Relaxed)
                    && TRIGGER
                        .compare_exchange(
                            pointer,
                            null_mut(),
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                {
                    let gate = if sample.mode == 4 {
                        Some(
                            scheduler()
                                .try_core_scheduler(0)
                                .expect("scheduler probe cannot acquire gate"),
                        )
                    } else {
                        None
                    };
                    let before = scheduler()
                        .try_get_current_task(0)
                        .map(|task| task.task_id());
                    sample
                        .requested
                        .store(ActivePlatform::ordered_cycle_counter(), Ordering::Release);
                    assert!(ActivePlatform::send_ipi(
                        sample.target.load(Ordering::Relaxed) as u32,
                        sample.vector.load(Ordering::Relaxed) as u8
                    ));
                    if sample.mode == 3 || sample.mode == 4 {
                        let deadline = ActivePlatform::ordered_cycle_counter()
                            + ActivePlatform::cycle_counter_frequency_hz();
                        ActivePlatform::enable_interrupts();
                        while sample.finished.load(Ordering::Acquire) == 0 {
                            if ActivePlatform::ordered_cycle_counter() >= deadline {
                                ActivePlatform::disable_interrupts();
                                panic!("nested IRQ wake did not complete");
                            }
                            spin_loop();
                        }
                        ActivePlatform::disable_interrupts();
                        assert!(current_is_in_interrupt());
                        assert_eq!(
                            scheduler()
                                .try_get_current_task(0)
                                .map(|task| task.task_id()),
                            before,
                            "nested IRQ switched the outer task"
                        );
                        sample.nested_completed.store(true, Ordering::Release);
                    }
                    drop(gate);
                }
            }
        }
        bench_submit_interrupt_sample_current_core(unsafe { &*state });
    }
    #[cfg(not(feature = "kernel-bench"))]
    let _ = state;
}

pub fn set_num_cores(n: usize) {
    let n = n.max(1);
    NUM_CORES.store(n, Ordering::Relaxed);

    unsafe {
        TIMER_TIME_SCHED.init(n, || AtomicUsize::new(0));
        PER_CORE_SWITCHES.init(n, || AtomicUsize::new(0));
        APIC_TICKS_PER_NS.init(n, || AtomicU64::new(0));
    }
}
