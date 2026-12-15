use alloc::format;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::hint::black_box;
use core::sync::atomic::{AtomicUsize, Ordering};
use crate::platform::{ActivePlatform, TimerPlatform};
use crate::scheduling::runtime::KernelExecutorPlatform;
use crate::structs::stopwatch::Stopwatch;
use kernel_executor::runtime::{
    TaskOutcome, spawn, spawn_blocking, spawn_blocking_many, spawn_detached,
};
use kernel_types::async_ffi::{AbiFuture, FutureExt};
use kernel_types::benchmark::{
    BenchMetricDirection, BenchMetricUnit, BenchRunHandle, BenchSuiteStatus,
};
use super::{
    bench_case_end, bench_case_fail, bench_case_start, bench_measure, bench_measure_with_tolerance,
    bench_region,
};
use super::boot_state::current_repetition;
use super::task_batch::yield_once;

#[derive(Clone, Copy)]
enum SpawnCase {
    Latency,
    Spawn,
    Detached,
    Blocking,
    BlockingMany,
}

const TASKS: usize = 256;
const TRIALS: usize = 15;
const TOLERANCE_PERCENT: f64 = 5.0;

pub(super) extern "C" fn suite<const LATENCY: bool>(
    handle: BenchRunHandle,
) -> AbiFuture<'static, BenchSuiteStatus> {
    async move {
        let mut cases = [
            ("spawn_owned_to_run", SpawnCase::Latency),
            ("spawn_join_owned", SpawnCase::Spawn),
            ("spawn_detached", SpawnCase::Detached),
            ("spawn_blocking", SpawnCase::Blocking),
            ("spawn_blocking_many", SpawnCase::BlockingMany),
        ];
        let cases = if LATENCY { &mut cases[..1] } else { &mut cases[1..] };
        let repetition = current_repetition().await;
        let case_count = cases.len();
        cases.rotate_left(repetition.saturating_sub(1) as usize % case_count);

        for &(case, kind) in cases.iter() {
            if !bench_case_start(handle, case.to_string()) {
                return BenchSuiteStatus::Failed;
            }

            let mut timer_ns = 0;
            for _ in 0..TASKS {
                timer_ns += if LATENCY {
                    let started = ActivePlatform::ordered_cycle_counter();
                    let finished = ActivePlatform::ordered_cycle_counter();
                    black_box(Stopwatch::from_cycles(finished - started).as_nanos() as u64)
                } else {
                    let timer = Stopwatch::start();
                    black_box(timer.elapsed_nanos())
                };
            }
            bench_measure(
                handle,
                "timer_ns_per_call".to_string(),
                timer_ns as f64 / TASKS as f64,
                BenchMetricUnit::Nanoseconds,
                BenchMetricDirection::Informational,
            );

            for trial in 0..=TRIALS {
                let mut elapsed = 0;
                let mut completed = 0;
                match kind {
                    SpawnCase::Latency => {
                        let mut samples = Vec::with_capacity(TASKS);
                        let region = (trial != 0).then(|| bench_region(handle, "spawn-to-run", trial));
                        for _ in 0..TASKS {
                            let future = async { ActivePlatform::ordered_cycle_counter() };
                            let started = ActivePlatform::ordered_cycle_counter();
                            let outcome =
                                spawn::<KernelExecutorPlatform, _, _>(future).await;
                            let TaskOutcome::Completed(running) = outcome else {
                                drop(region);
                                bench_case_fail(handle, "spawn_owned_to_run: task did not complete".into());
                                bench_case_end(handle);
                                return BenchSuiteStatus::Failed;
                            };
                            let Some(cycles) = running.checked_sub(started) else {
                                drop(region);
                                bench_case_fail(
                                    handle,
                                    "spawn_owned_to_run: cycle counter moved backwards".into(),
                                );
                                bench_case_end(handle);
                                return BenchSuiteStatus::Failed;
                            };
                            let nanos = Stopwatch::from_cycles(cycles).as_nanos() as u64;
                            samples.push(nanos);
                            elapsed += nanos;
                            completed += 1;
                        }
                        drop(region);
                        if trial != 0 {
                            samples.sort_unstable();
                            for (metric, value) in [
                                (
                                    "spawn_to_run_p50_ns",
                                    (samples[TASKS / 2 - 1] as f64 + samples[TASKS / 2] as f64) / 2.0,
                                ),
                                (
                                    "spawn_to_run_p95_ns",
                                    crate::benchmarking::nearest_rank(&samples, 95) as f64,
                                ),
                                (
                                    "spawn_to_run_p99_ns",
                                    crate::benchmarking::nearest_rank(&samples, 99) as f64,
                                ),
                            ] {
                                bench_measure_with_tolerance(
                                    handle,
                                    metric.to_string(),
                                    value,
                                    BenchMetricUnit::Nanoseconds,
                                    BenchMetricDirection::LowerIsBetter,
                                    Some(TOLERANCE_PERCENT),
                                );
                            }
                        }
                    }
                    SpawnCase::Spawn => {
                        let mut joins = Vec::with_capacity(TASKS);
                        let region = (trial != 0).then(|| bench_region(handle, "submit", trial));
                        for value in 0..TASKS {
                            let future = async move { black_box(value) };
                            let timer = Stopwatch::start();
                            let join = spawn::<KernelExecutorPlatform, _, _>(future);
                            elapsed += timer.elapsed_nanos();
                            joins.push(join);
                        }
                        drop(region);
                        completed = count_completed(joins).await;
                    }
                    SpawnCase::Detached => {
                        let count = Arc::new(AtomicUsize::new(0));
                        let region = (trial != 0).then(|| bench_region(handle, "submit", trial));
                        for value in 0..TASKS {
                            let count = count.clone();
                            let future = async move {
                                black_box(value);
                                count.fetch_add(1, Ordering::Release);
                            };
                            let timer = Stopwatch::start();
                            spawn_detached::<KernelExecutorPlatform, _>(future);
                            elapsed += timer.elapsed_nanos();
                        }
                        drop(region);
                        while count.load(Ordering::Acquire) != TASKS {
                            yield_once().await;
                        }
                        completed = count.load(Ordering::Acquire);
                    }
                    SpawnCase::Blocking => {
                        let mut joins = Vec::with_capacity(TASKS);
                        let region = (trial != 0).then(|| bench_region(handle, "submit", trial));
                        for value in 0..TASKS {
                            let job = move || black_box(value);
                            let timer = Stopwatch::start();
                            let join = spawn_blocking::<KernelExecutorPlatform, _, _>(job);
                            elapsed += timer.elapsed_nanos();
                            joins.push(join);
                        }
                        drop(region);
                        completed = count_completed(joins).await;
                    }
                    SpawnCase::BlockingMany => {
                        let jobs = (0..TASKS).map(|value| move || black_box(value)).collect();
                        let region = (trial != 0).then(|| bench_region(handle, "submit", trial));
                        let timer = Stopwatch::start();
                        let joins = spawn_blocking_many::<KernelExecutorPlatform, _, _>(jobs);
                        elapsed = timer.elapsed_nanos();
                        drop(region);
                        completed = count_completed(joins).await;
                    }
                }

                if completed != TASKS || elapsed == 0 {
                    bench_case_fail(
                        handle,
                        format!("{case}: completed {completed}/{TASKS} tasks in {elapsed} ns"),
                    );
                    bench_case_end(handle);
                    return BenchSuiteStatus::Failed;
                }
                if trial != 0 {
                    bench_measure_with_tolerance(
                        handle,
                        if LATENCY { "spawn_to_run_ns" } else { "submit_ns_per_task" }.to_string(),
                        elapsed as f64 / TASKS as f64,
                        BenchMetricUnit::Nanoseconds,
                        BenchMetricDirection::LowerIsBetter,
                        Some(TOLERANCE_PERCENT),
                    );
                }
                yield_once().await;
            }
            bench_case_end(handle);
        }
        BenchSuiteStatus::Passed
    }
    .into_abi()
}

async fn count_completed<F: core::future::Future<Output = TaskOutcome<usize>>>(joins: Vec<F>) -> usize {
    let mut completed = 0;
    for (expected, join) in joins.into_iter().enumerate() {
        if matches!(join.await, TaskOutcome::Completed(actual) if actual == expected) {
            completed += 1;
        }
    }
    completed
}
