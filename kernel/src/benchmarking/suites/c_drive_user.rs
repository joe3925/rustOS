use super::DISK_TOLERANCE_PERCENT;
use crate::benchmarking::boot_state::current_repetition;
use crate::benchmarking::{
    bench_case_end, bench_case_fail, bench_case_start, bench_measure_with_tolerance, bench_region,
    capture_enabled,
};
use crate::executable::pe_loadable::PELoader;
use crate::file_system::file::File;
use crate::security::{Launch, Security};
use crate::{println, vec};
use alloc::format;
use alloc::string::ToString;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use c_drive_bench::{CASES, REPORT_PATH, Report};
use kernel_types::async_ffi::{AbiFuture, FutureExt};
use kernel_types::benchmark::{
    BenchMetricDirection, BenchMetricUnit, BenchRunHandle, BenchSuiteStatus,
};
use kernel_types::fs::Path;
use user_types::fs::OpenFlags;
use user_types::startup::ExitReason;

pub(super) extern "C" fn c_drive_user_suite(
    handle: BenchRunHandle,
) -> AbiFuture<'static, BenchSuiteStatus> {
    async move {
        let repetition = current_repetition().await;
        let seed = 0x2026_1104u64.wrapping_add(repetition as u64);
        let mut modes = [0, 1, 2];
        modes.rotate_left(repetition.saturating_sub(1) % CASES.len());
        let selected = match option_env!("RUSTOS_BENCH_C_DRIVE_CASE") {
            Some("write-through") => Some("read-write"),
            allowed @ (None | Some("buffered" | "cached" | "read-write")) => allowed,
            Some(unknown) => {
                println!("[disk-bench] unknown C drive case {unknown}");
                return BenchSuiteStatus::Failed;
            }
        };

        for index in modes {
            let case = CASES[index];
            if selected.is_some_and(|name| name != case.name) {
                continue;
            }
            if !bench_case_start(handle, case.name.to_string()) {
                return BenchSuiteStatus::Failed;
            }
            let mode = if case.flags.contains(OpenFlags::WriteThrough) {
                "write-through"
            } else {
                case.name
            };
            let total_bytes = (case.file_bytes * case.passes) as u64;
            println!(
                "[disk-bench] path={} mode={mode} userspace=true total_per_pass={} MiB passes={} total_bytes={total_bytes} seed={seed} flags={}",
                case.path,
                case.file_bytes / 1024 / 1024,
                case.passes,
                case.flags.0,
            );

            let result = async {
                let mut arguments = vec![index as u8];
                arguments.extend_from_slice(&seed.to_le_bytes());
                let launch = Launch {
                    image: Path::from_string("C:/System/c_drive_user.exe")
                        .map_err(|e| format!("Invalid benchmark image path {e:?}"))?,
                    security: Arc::new(Security::default()),
                    boot_image: None,
                    bootstrap_queue: None,
                    working_directory: None,
                    arguments,
                    environment: Vec::new(),
                    stdio: [None, None, None],
                };
                let region = capture_enabled(handle).then(|| bench_region(handle, "userspace", 0));
                let child = PELoader::load(launch, Weak::new())
                    .await
                    .map_err(|e| format!("Cannot launch C drive benchmark {e:?}"))?;
                let exited = child.read().exited.clone();
                let status = exited.wait().await;
                drop(region);
                if status.reason != ExitReason::Exited || status.code != 0 {
                    return Err(format!("C drive benchmark failed {status:?}"));
                }

                let path = Path::from_string(REPORT_PATH)
                    .map_err(|e| format!("Invalid benchmark report path {e:?}"))?;
                let output = File::open(&path, OpenFlags::Open | OpenFlags::ReadOnly)
                    .await
                    .map_err(|e| format!("Cannot open benchmark report {e:?}"))?;
                let mut report = Report::default();
                let read = output.read_exact_at(0, report.bytes()).await;
                output.close().await.map_err(|e| format!("Cannot close benchmark report {e:?}"))?;
                read.map_err(|e| format!("Cannot read benchmark report {e:?}"))?;

                let workload = case.workload(seed);
                if report.workload != workload {
                    return Err(format!("Unexpected C drive workload {:?}", report.workload));
                }
                for (sample, size) in report.sizes.iter().zip(workload.ordered_sizes()) {
                    let ops = case.file_bytes.div_ceil(size) as u64;
                    let writes = &sample.write_ns[..case.passes];
                    let reads = &sample.read_ns[..case.passes];
                    if sample.size != size as u64
                        || sample.write_bytes != total_bytes
                        || sample.read_bytes != total_bytes
                        || sample.write_blocks != ops * case.passes as u64
                        || sample.read_blocks != ops * case.passes as u64
                        || writes.contains(&0)
                        || reads.contains(&0)
                        || sample.flush_ns == 0
                    {
                        return Err(format!("Invalid C drive sample for {size} bytes"));
                    }

                    println!(
                        "[disk-bench-sample] mode={mode} size={size} file_bytes={} passes={} write_bytes={} write_ns={} read_bytes={} read_ns={} flush_ns={} write_blocks={} read_blocks={}",
                        case.file_bytes,
                        case.passes,
                        sample.write_bytes,
                        writes.iter().sum::<u64>(),
                        sample.read_bytes,
                        reads.iter().sum::<u64>(),
                        sample.flush_ns,
                        sample.write_blocks,
                        sample.read_blocks,
                    );
                    for (direction, times) in [("write", writes), ("read", reads)] {
                        for &elapsed in times {
                            bench_measure_with_tolerance(
                                handle,
                                format!("{direction}_ns_per_op.{}k", size / 1024),
                                (elapsed / ops) as f64,
                                BenchMetricUnit::Nanoseconds,
                                BenchMetricDirection::LowerIsBetter,
                                Some(DISK_TOLERANCE_PERCENT),
                            );
                        }
                    }
                }
                Ok(())
            }
            .await;

            if let Err(error) = result {
                bench_case_fail(handle, error);
                bench_case_end(handle);
                return BenchSuiteStatus::Failed;
            }
            bench_case_end(handle);
        }
        BenchSuiteStatus::Passed
    }
    .into_abi()
}
