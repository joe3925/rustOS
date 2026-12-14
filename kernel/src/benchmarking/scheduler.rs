use alloc::format;
use alloc::boxed::Box;
use alloc::vec::Vec;
use crate::memory::paging::stack::StackSize;
use crate::platform::{ActivePlatform, CpuPlatform, TimerPlatform};
use crate::scheduling::domain::TaskSchedBinding;
use crate::scheduling::runtime::yield_now;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::{Task, TaskHandle};
use kernel_types::benchmark::{BenchMetricDirection, BenchMetricUnit, BenchRunHandle};
use super::{bench_case_end, bench_case_start, bench_measure};

pub(super) mod dispatch;
pub(super) mod handoff;
pub(super) mod lifecycle;

const TRIALS: usize = 5;
const SAMPLES: usize = 256;

fn clock_cost(handle: BenchRunHandle) {
    assert!(bench_case_start(handle, "clock".into()));
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let cpu = ActivePlatform::current_cpu_id();
        let start = ActivePlatform::ordered_cycle_counter();
        let end = ActivePlatform::ordered_cycle_counter();
        if ActivePlatform::current_cpu_id() == cpu && end >= start {
            samples.push(end - start);
        }
    }
    distribution(handle, "ordered_counter_pair", &mut samples);
    bench_case_end(handle);
}

extern "C" fn entry(context: usize) {
    let work = unsafe { Box::from_raw(context as *mut Box<dyn FnOnce() + Send>) };
    work();
}

fn thread(work: impl FnOnce() + Send + 'static, binding: TaskSchedBinding) -> TaskHandle {
    let work: Box<dyn FnOnce() + Send> = Box::new(work);
    Task::new_kernel_mode_with_sched_binding(
        entry,
        Box::into_raw(Box::new(work)) as usize,
        StackSize::Small,
        "scheduler-bench".into(),
        0,
        binding,
    )
}

fn retire(tasks: Vec<TaskHandle>) {
    let deadline =
        ActivePlatform::ordered_cycle_counter() + 10 * ActivePlatform::cycle_counter_frequency_hz();
    for task in &tasks {
        while scheduler().get_task_by_id(task.task_id()).is_some() {
            assert!(
                ActivePlatform::ordered_cycle_counter() < deadline,
                "benchmark thread did not exit"
            );
            yield_now();
        }
    }
    drop(tasks);
    scheduler().reap_retired_tasks();
}

fn distribution(handle: BenchRunHandle, name: &str, cycles: &mut [u64]) {
    bench_measure(
        handle,
        format!("{name}.samples"),
        cycles.len() as f64,
        BenchMetricUnit::Count,
        BenchMetricDirection::Informational,
    );
    if cycles.is_empty() {
        return;
    }
    cycles.sort_unstable();
    let scale = 1e9 / ActivePlatform::cycle_counter_frequency_hz() as f64;
    let sum: u128 = cycles.iter().map(|&value| value as u128).sum();
    for (statistic, value) in [
        ("min", cycles[0] as f64),
        ("mean", sum as f64 / cycles.len() as f64),
        ("p50", crate::benchmarking::nearest_rank(&cycles, 50) as f64),
        ("p95", crate::benchmarking::nearest_rank(&cycles, 95) as f64),
        ("p99", crate::benchmarking::nearest_rank(&cycles, 99) as f64),
        ("max", cycles[cycles.len() - 1] as f64),
    ] {
        bench_measure(
            handle,
            format!("{name}.{statistic}"),
            value * scale,
            BenchMetricUnit::Nanoseconds,
            BenchMetricDirection::LowerIsBetter,
        );
    }
}
