use super::platform::X86Platform;
use crate::platform::{BenchmarkPlatform, CpuPlatform, current_is_in_interrupt};
use crate::scheduling::task::TaskHandle;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use kernel_types::benchmark::{BENCH_FRAME_KIND_PE_X64, BenchSuiteDescriptor};
use kernel_types::port::Port;
use scheduler_wake::{ACTIVE_SIGNAL, ORDER_SELECTED, ORDER_TASK};

mod irq_wake;
pub(super) mod scheduler_wake;

impl BenchmarkPlatform for X86Platform {
    type FwCfg = ();
    const PE_FRAME_KIND: u32 = BENCH_FRAME_KIND_PE_X64;

    fn open_fw_cfg() -> Option<Self::FwCfg> {
        Some(())
    }

    fn select_fw_cfg(_config: &Self::FwCfg, key: u16) {
        unsafe { Port::<u16>::new(0x510).write(key) };
    }

    fn read_fw_cfg(_config: &Self::FwCfg) -> u8 {
        unsafe { Port::<u8>::new(0x511).read() }
    }

    fn add_benchmark_suites(suites: &mut Vec<BenchSuiteDescriptor>) {
        suites.push(BenchSuiteDescriptor::new(
            "scheduler.wake",
            "IRQ return, parked wakes, nesting, and normal queue order",
            vec!["irq".to_string(), "scheduler".to_string()],
            scheduler_wake::suite,
        )
        .with_independent_boots(4));
        suites.push(BenchSuiteDescriptor::new(
            "irq.wake",
            "APIC interrupt to shared IRQ waiter resume",
            vec!["irq".to_string(), "executor".to_string()],
            irq_wake::suite,
        )
        .with_independent_boots(5));
    }

    fn record_task_selection(task_id: u64) {
        if ORDER_TASK.load(Ordering::Acquire) == task_id {
            ORDER_SELECTED.store(true, Ordering::Release);
        }
    }

    fn record_worker_signal(task: &TaskHandle) {
        if current_is_in_interrupt() {
            let pointer = ACTIVE_SIGNAL[Self::current_cpu_id()]
                .load(Ordering::Relaxed);
            if let Some(sample) = unsafe { pointer.as_ref() } {
                sample.signal_calls.fetch_add(1, Ordering::Relaxed);
                sample.signal_task.store(task.task_id(), Ordering::Relaxed);
                sample.signal_cpu.store(task.target_cpu(), Ordering::Relaxed);
                sample.signal_state.store(task.sched_state() as usize, Ordering::Relaxed);
            }
        }
    }
}
