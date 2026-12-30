use alloc::{format, vec};
use alloc::string::ToString;
use alloc::vec::Vec;
use core::hint::black_box;
use crate::platform::{ActivePlatform, BenchmarkPlatform, CpuPlatform};
use crate::structs::stopwatch::Stopwatch;
use kernel_types::async_ffi::{AbiFuture, FutureExt};
use kernel_types::benchmark::{
    BenchMetricDirection, BenchMetricUnit, BenchRunHandle, BenchSuiteDescriptor, BenchSuiteStatus,
};
use kernel_types::dma::{
    IoBuffer, IoBufferBacking, IoBufferBackingConfig, IoBufferBackingDesc, IoBufferBackingScratch,
};
use super::{
    bench_case_end, bench_case_fail, bench_case_start, bench_measure, bench_measure_with_tolerance,
    bench_region, boot, heap, memory, spawn,
};
use super::boot_state::current_repetition;
use super::c_drive::bench_c_drive_io;
use super::multi_file::multi_file_suite;
use super::scheduler::{handoff, lifecycle};
use super::scheduler::dispatch::suite;
use super::task_batch::run_task_batch;

/// Independent boots dominate confidence. More boots narrow uncertainty but increase CI time.
/// Ten is the practical minimum for xtask's 99% model; 8â€“12 is the recommended range.
const INDEPENDENT_BOOTS: u16 = 10;
const QUEUE_TASKS_PER_CPU: usize = 4_096;
const QUEUE_TRIALS: usize = 15;
/// Queue duration is the most direct executor timing and is relatively stable. 2â€“5% is
/// recommended; lowering it detects smaller slowdowns but demands a quieter host.
const QUEUE_DURATION_TOLERANCE_PERCENT: f64 = 3.0;
/// Throughput is derived from duration and tends to amplify jitter. 5â€“10% is recommended.
pub(super) const THROUGHPUT_TOLERANCE_PERCENT: f64 = 8.0;
/// Largest disk slowdown treated as practically unchanged. Lower values catch smaller changes but
/// warn more often; 5â€“10% is recommended for end-to-end virtual-disk benchmarks.
const DISK_TOLERANCE_PERCENT: f64 = 8.0;
const IOBUFFER_TOLERANCE_PERCENT: f64 = 2.0;
const IOBUFFER_TRIALS: usize = 15;
const IOBUFFER_LEASE_OPS: usize = 20_000;
const IOBUFFER_SPLIT_OPS: usize = 1_000;

pub fn descriptors() -> Vec<BenchSuiteDescriptor> {
    let heap_boots = if option_env!("LEEWARD_BENCH_TAGS")
        .unwrap_or_default()
        .split(',')
        .any(|tag| tag == "ci")
    {
        INDEPENDENT_BOOTS
    } else {
        3
    };
    let mut suites = vec![
        BenchSuiteDescriptor::new(
            "boot",
            "Kernel entry to system volume attachment",
            vec!["boot".to_string()],
            boot::suite,
        )
        .with_independent_boots(INDEPENDENT_BOOTS),
        BenchSuiteDescriptor::new(
            "scheduler.dispatch",
            "Kernel thread yields, preemption, CPU balance, priorities, and domains",
            vec!["scheduler".to_string()],
            suite,
        )
        .with_independent_boots(INDEPENDENT_BOOTS),
        BenchSuiteDescriptor::new(
            "scheduler.handoff",
            "Kernel thread wake round trips, wake contention, and domain migration",
            vec!["scheduler".to_string()],
            handoff::suite,
        )
        .with_independent_boots(INDEPENDENT_BOOTS),
        BenchSuiteDescriptor::new(
            "scheduler.lifecycle",
            "Kernel thread construction, admission, first dispatch, and retirement",
            vec!["scheduler".to_string()],
            lifecycle::suite,
        )
        .with_independent_boots(INDEPENDENT_BOOTS),
    ];
    ActivePlatform::add_benchmark_suites(&mut suites);
    suites.extend([
        BenchSuiteDescriptor::new(
            "heap.mimalloc",
            "Parallel mimalloc allocation and free",
            vec!["ci".to_string(), "heap".to_string()],
            heap::suite,
        )
        .with_independent_boots(heap_boots),
        BenchSuiteDescriptor::new(
            "memory.simd",
            "Memory primitives, frame bitmaps, registry checksums and console drawing",
            vec!["memory".to_string()],
            memory::suite,
        )
        .with_independent_boots(INDEPENDENT_BOOTS),
        BenchSuiteDescriptor::new(
            "executor.runtime",
            "Executor queue-pressure performance",
            vec!["ci".to_string(), "executor".to_string()],
            executor_suite,
        )
        .with_independent_boots(INDEPENDENT_BOOTS),
        BenchSuiteDescriptor::new(
            "executor.spawn",
            "Kernel executor spawn call cost",
            vec!["ci".to_string(), "executor".to_string()],
            spawn::suite::<false>,
        )
        .with_independent_boots(INDEPENDENT_BOOTS),
        BenchSuiteDescriptor::new(
            "executor.spawn-latency",
            "Async spawn to first poll with one task in flight",
            vec!["ci".to_string(), "executor".to_string()],
            spawn::suite::<true>,
        )
        .with_independent_boots(INDEPENDENT_BOOTS),
        BenchSuiteDescriptor::new(
            "io.c-drive",
            "End-to-end C drive read/write workload",
            vec!["ci".to_string(), "io".to_string()],
            c_drive_suite,
        )
        .with_independent_boots(INDEPENDENT_BOOTS),
        BenchSuiteDescriptor::new(
            "io.multi-file",
            "Concurrent file I/O on the kernel executor",
            vec!["io".to_string(), "concurrent".to_string()],
            multi_file_suite,
        )
        .with_independent_boots(INDEPENDENT_BOOTS),
        BenchSuiteDescriptor::new(
            "io.iobuffer",
            "I/O buffer lease and scratch performance",
            vec!["ci".to_string(), "io".to_string()],
            iobuffer_suite,
        )
        .with_independent_boots(INDEPENDENT_BOOTS),
    ]);
    suites
}

fn measure_lease_create_drop(
    handle: BenchRunHandle,
    backing: &IoBufferBacking<'_>,
    warmup_len: usize,
    ranges: &[(usize, usize, &'static str)],
) {
    for _ in 0..1_000 {
        drop(black_box(backing.create_to_device(0, warmup_len).unwrap()));
    }

    for trial in 0..IOBUFFER_TRIALS {
        for &(offset, len, metric) in ranges {
            let region = bench_region(handle, metric, trial);
            let timer = Stopwatch::start();
            for _ in 0..IOBUFFER_LEASE_OPS {
                drop(black_box(
                    backing
                        .create_to_device(black_box(offset), black_box(len))
                        .unwrap(),
                ));
            }
            let elapsed = timer.elapsed_nanos();
            drop(region);
            bench_measure_with_tolerance(
                handle,
                metric.to_string(),
                elapsed as f64 / IOBUFFER_LEASE_OPS as f64,
                BenchMetricUnit::Nanoseconds,
                BenchMetricDirection::LowerIsBetter,
                Some(IOBUFFER_TOLERANCE_PERCENT),
            );
        }
    }
}

extern "C" fn iobuffer_suite(handle: BenchRunHandle) -> AbiFuture<'static, BenchSuiteStatus> {
    async move {
        if !bench_case_start(handle, "lease-create-drop".to_string()) {
            return BenchSuiteStatus::Failed;
        }

        let mib = 1024 * 1024;
        let mut bytes = vec![0u8; 2 * mib];
        let backing = match IoBufferBacking::new(
            IoBufferBackingDesc::SliceMut(&mut bytes),
            IoBufferBackingConfig::worst_case_for_len(2 * mib),
        ) {
            Ok(backing) => backing,
            Err(error) => {
                bench_case_fail(
                    handle,
                    format!("backing construction failed: {error:?}"),
                );
                bench_case_end(handle);
                return BenchSuiteStatus::Failed;
            }
        };

        let ranges: &[(usize, usize, &str)] = &[
            (0, 1024, "create_drop.1k"),
            (0, 16 * 1024, "create_drop.16k"),
            (0, 64 * 1024, "create_drop.64k"),
            (0, 256 * 1024, "create_drop.256k"),
            (0, 2 * mib, "create_drop.2m"),
            (128, 64 * 1024, "create_drop.unaligned_64k"),
        ];
        let empty = backing.create_to_device(backing.len(), 0).unwrap();
        measure_lease_create_drop(handle, &backing, 16 * 1024, ranges);
        drop(empty);
        bench_case_end(handle);

        if !bench_case_start(handle, "lease-create-drop-inline".to_string()) {
            return BenchSuiteStatus::Failed;
        }
        measure_lease_create_drop(handle, &backing, 16 * 1024, &[
            (0, 1024, "create_drop.1k"),
            (128, 64 * 1024, "create_drop.unaligned_64k"),
            (0, 2 * mib, "create_drop.2m"),
        ]);
        bench_case_end(handle);

        if !bench_case_start(handle, "split-drop".to_string()) {
            return BenchSuiteStatus::Failed;
        }
        for _ in 0..100 {
            let mut tail = backing.create_to_device(0, 2 * mib).unwrap();
            while tail.len() > 64 * 1024 {
                let (piece, rest) = tail.split_at(64 * 1024).unwrap();
                drop(piece);
                tail = rest;
            }
            drop(tail);
        }
        for trial in 0..IOBUFFER_TRIALS {
            let region = bench_region(handle, "split", trial);
            let timer = Stopwatch::start();
            for _ in 0..IOBUFFER_SPLIT_OPS {
                let mut tail = backing.create_to_device(0, 2 * mib).unwrap();
                while tail.len() > 64 * 1024 {
                    let (piece, rest) = tail.split_at(black_box(64 * 1024)).unwrap();
                    drop(black_box(piece));
                    tail = rest;
                }
                drop(black_box(tail));
            }
            let elapsed = timer.elapsed_nanos();
            drop(region);
            bench_measure_with_tolerance(
                handle,
                "split_drop.2m_by_64k".to_string(),
                elapsed as f64 / IOBUFFER_SPLIT_OPS as f64,
                BenchMetricUnit::Nanoseconds,
                BenchMetricDirection::LowerIsBetter,
                Some(IOBUFFER_TOLERANCE_PERCENT),
            );
        }
        drop(backing);
        bench_case_end(handle);

        if !bench_case_start(handle, "scratch-reuse".to_string()) {
            return BenchSuiteStatus::Failed;
        }
        let mut scratch_bytes = vec![0u8; 64 * 1024];
        let mut scratch = IoBufferBackingScratch::new();
        let high_water = IoBufferBacking::from_scratch(
            IoBufferBackingDesc::SliceMut(&mut scratch_bytes),
            IoBufferBackingConfig::worst_case_for_len(64 * 1024),
            scratch,
        )
        .unwrap();
        scratch = high_water.into_scratch().unwrap_or_else(|_| panic!("active I/O backing cannot become scratch"));
        for _ in 0..1_000 {
            let backing = IoBufferBacking::from_scratch(
                IoBufferBackingDesc::SliceMut(&mut scratch_bytes[..4]),
                IoBufferBackingConfig::worst_case_for_len(4),
                scratch,
            )
            .unwrap();
            drop(backing.create_from_device(0, 4).unwrap());
            scratch = backing.into_scratch().unwrap_or_else(|_| panic!("active I/O backing cannot become scratch"));
        }
        for trial in 0..IOBUFFER_TRIALS {
            let region = bench_region(handle, "scratch", trial);
            let timer = Stopwatch::start();
            for _ in 0..IOBUFFER_LEASE_OPS {
                let backing = IoBufferBacking::from_scratch(
                    IoBufferBackingDesc::SliceMut(&mut scratch_bytes[..4]),
                    IoBufferBackingConfig::worst_case_for_len(4),
                    scratch,
                )
                .unwrap();
                drop(black_box(backing.create_from_device(0, 4).unwrap()));
                scratch = backing.into_scratch().unwrap_or_else(|_| panic!("active I/O backing cannot become scratch"));
            }
            let elapsed = timer.elapsed_nanos();
            drop(region);
            bench_measure_with_tolerance(
                handle,
                "high_water_64k_then_4b".to_string(),
                elapsed as f64 / IOBUFFER_LEASE_OPS as f64,
                BenchMetricUnit::Nanoseconds,
                BenchMetricDirection::LowerIsBetter,
                Some(IOBUFFER_TOLERANCE_PERCENT),
            );
        }
        bench_case_end(handle);

        if !bench_case_start(handle, "virtual-create-drop".to_string()) {
            return BenchSuiteStatus::Failed;
        }
        for trial in 0..IOBUFFER_TRIALS {
            let region = bench_region(handle, "virtual", trial);
            let timer = Stopwatch::start();
            for _ in 0..IOBUFFER_LEASE_OPS {
                let mut buffer = unsafe {
                    IoBuffer::from_virt_from_device(
                        black_box(scratch_bytes.as_mut_ptr() as usize),
                        black_box(4),
                    )
                };
                black_box(buffer.try_as_mut_slice().unwrap());
                drop(black_box(buffer));
            }
            let elapsed = timer.elapsed_nanos();
            drop(region);
            bench_measure_with_tolerance(
                handle,
                "create_drop.4b".to_string(),
                elapsed as f64 / IOBUFFER_LEASE_OPS as f64,
                BenchMetricUnit::Nanoseconds,
                BenchMetricDirection::LowerIsBetter,
                Some(IOBUFFER_TOLERANCE_PERCENT),
            );
        }
        bench_case_end(handle);

        let whole: &[(usize, usize, &str)] = &[(0, 8 * mib, "create_drop.8m")];
        for (case, size, held_offset, warmup_len, requests) in [
            ("lease-create-drop-shared", 4 * mib, Some(2 * mib), 16 * 1024, ranges),
            ("lease-create-drop-whole", 8 * mib, None, 8 * mib, whole),
        ] {
            if !bench_case_start(handle, case.to_string()) {
                return BenchSuiteStatus::Failed;
            }
            bytes.resize(size, 0);
            let backing = IoBufferBacking::new(
                IoBufferBackingDesc::SliceMut(&mut bytes),
                IoBufferBackingConfig::worst_case_for_len(size),
            )
            .unwrap();
            let in_flight = held_offset.map(|offset| backing.create_to_device(offset, 1024).unwrap());
            measure_lease_create_drop(handle, &backing, warmup_len, requests);
            drop(in_flight);
            bench_case_end(handle);
        }
        BenchSuiteStatus::Passed
    }
    .into_abi()
}

extern "C" fn executor_suite(handle: BenchRunHandle) -> AbiFuture<'static, BenchSuiteStatus> {
    async move {
        if !executor_queue_stress(handle).await {
            return BenchSuiteStatus::Failed;
        }
        BenchSuiteStatus::Passed
    }
    .into_abi()
}

async fn executor_queue_stress(handle: BenchRunHandle) -> bool {
    if !bench_case_start(handle, "queue-stress".to_string()) {
        return false;
    }

    let task_count = QUEUE_TASKS_PER_CPU.saturating_mul(ActivePlatform::processor_count().max(1));
    let warmup = run_task_batch(task_count, queue_value).await;
    for (cpu, tasks) in warmup.cpu_tasks.into_iter().enumerate() {
        bench_measure(
            handle,
            format!("warmup_tasks.cpu{cpu}"),
            tasks as f64,
            BenchMetricUnit::Count,
            BenchMetricDirection::Informational,
        );
    }

    for trial in 0..QUEUE_TRIALS {
        let region = bench_region(handle, "batch", trial);
        let timer = Stopwatch::start();
        let checksum = run_task_batch(task_count, queue_value).await.checksum;
        let elapsed = timer.elapsed_nanos();
        drop(region);
        black_box(checksum);

        if elapsed == 0 {
            bench_case_fail(
                handle,
                "platform timer returned a zero duration".to_string(),
            );
            bench_case_end(handle);
            return false;
        }

        bench_measure_with_tolerance(
            handle,
            "duration".to_string(),
            elapsed as f64,
            BenchMetricUnit::Nanoseconds,
            BenchMetricDirection::LowerIsBetter,
            Some(QUEUE_DURATION_TOLERANCE_PERCENT),
        );
        bench_measure_with_tolerance(
            handle,
            "throughput".to_string(),
            task_count as f64 * 1_000_000_000.0 / elapsed as f64,
            BenchMetricUnit::OperationsPerSecond,
            BenchMetricDirection::HigherIsBetter,
            Some(THROUGHPUT_TOLERANCE_PERCENT),
        );
    }

    bench_case_end(handle);
    true
}

fn queue_value(value: u64) -> u64 {
    let mut result = value.rotate_left(17);
    for round in 0..1_024u64 {
        result = result.rotate_left(29).wrapping_add(0x9e37_79b9_7f4a_7c15) ^ round;
    }
    result
}
extern "C" fn c_drive_suite(handle: BenchRunHandle) -> AbiFuture<'static, BenchSuiteStatus> {
    async move {
        let repetition = current_repetition().await;
        let seed = 0x2026_1104u64.wrapping_add(repetition as u64);
        let mib = 1024 * 1024;
        let gib = 1024 * mib;
        let mut modes = [
            ("buffered", gib, gib),
            ("cached", 10 * mib, 100 * mib),
            ("read-write", 10 * mib, 50 * mib),
        ];
        let mode_count = modes.len();
        modes.rotate_left(repetition.saturating_sub(1) as usize % mode_count);
        let selected = match option_env!("LEEWARD_BENCH_C_DRIVE_CASE") {
            Some("write-through") => Some("read-write"),
            allowed @ (None | Some("buffered" | "cached" | "read-write")) => allowed,
            Some(unknown) => {
                crate::println!("[disk-bench] unknown C drive case {unknown}");
                return BenchSuiteStatus::Failed;
            }
        };
        for (case_name, bytes_per_pass, total_bytes) in modes {
            if selected.is_some_and(|selected| selected != case_name) {
                continue;
            }
            if !bench_case_start(handle, case_name.to_string()) {
                return BenchSuiteStatus::Failed;
            }

            let Some(results) = bench_c_drive_io(
                case_name == "read-write",
                case_name == "cached",
                seed,
                bytes_per_pass,
                total_bytes,
                handle,
            )
            .await else {
                bench_case_fail(handle, "C drive workload failed".to_string());
                bench_case_end(handle);
                return BenchSuiteStatus::Failed;
            };
            for result in results.sizes {
                let size = format!("{}k", result.size_bytes / 1024);
                for value in result.write_ns_per_op {
                    bench_measure_with_tolerance(
                        handle,
                        format!("write_ns_per_op.{size}"),
                        value as f64,
                        BenchMetricUnit::Nanoseconds,
                        BenchMetricDirection::LowerIsBetter,
                        Some(DISK_TOLERANCE_PERCENT),
                    );
                }
                for value in result.read_ns_per_op {
                    bench_measure_with_tolerance(
                        handle,
                        format!("read_ns_per_op.{size}"),
                        value as f64,
                        BenchMetricUnit::Nanoseconds,
                        BenchMetricDirection::LowerIsBetter,
                        Some(DISK_TOLERANCE_PERCENT),
                    );
                }
            }
            bench_case_end(handle);
        }
        BenchSuiteStatus::Passed
    }
    .into_abi()
}
