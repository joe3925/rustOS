//! Kernel benchmarking services.
//!
//! Capture windows, suite orchestration, and concrete workloads deliberately
//! live in separate modules. The capture implementation remains the owner of
//! low-overhead span and sampling hooks used by drivers.

use crate::memory::heap::heap::{ALLOCATOR, BOOTSTRAP_HEAP_SIZE, mimalloc_os_heap_size};
use crate::memory::heap::mimalloc::MIMALLOC_ARENA_COMMITTED;
#[cfg(any(feature = "kernel-bench", feature = "kernel-correctness"))]
use crate::platform::{ActivePlatform, CpuPlatform, DebugPlatform};
use core::sync::atomic::Ordering;

#[cfg(feature = "kernel-bench")]
pub(crate) mod boot;
#[cfg(feature = "kernel-bench")]
pub(crate) mod boot_state;
#[cfg(all(feature = "kernel-bench", feature = "kernel-correctness"))]
compile_error!("kernel-bench and kernel-correctness require separate builds");
#[cfg(feature = "kernel-bench")]
mod c_drive;
#[cfg(feature = "kernel-bench")]
mod capture;
#[cfg(feature = "kernel-correctness")]
mod correctness;
#[cfg(feature = "kernel-bench")]
mod heap;
#[cfg(feature = "kernel-bench")]
mod memory;
#[cfg(feature = "kernel-bench")]
mod multi_file;
#[cfg(any(feature = "kernel-bench", feature = "kernel-correctness"))]
mod runner;
#[cfg(feature = "kernel-bench")]
mod scheduler;
#[cfg(feature = "kernel-bench")]
mod spawn;
#[cfg(feature = "kernel-bench")]
mod suites;
#[cfg(any(feature = "kernel-bench", feature = "kernel-correctness"))]
pub(crate) mod task_batch;

pub fn used_memory() -> usize {
    let capacity = BOOTSTRAP_HEAP_SIZE as usize + mimalloc_os_heap_size();
    capacity
        .saturating_sub(ALLOCATOR.free_memory())
        .saturating_add(MIMALLOC_ARENA_COMMITTED.load(Ordering::Relaxed))
}

#[cfg(feature = "kernel-bench")]
pub use capture::{
    bench_log_span_end, bench_span_begin, bench_span_guard,
    bench_submit_interrupt_sample_current_core, bench_submit_rip_sample,
};

#[cfg(feature = "kernel-bench")]
pub use runner::{
    BenchRegion, bench_region, bench_region_begin, bench_region_end, capture_enabled,
};

#[cfg(any(feature = "kernel-bench", feature = "kernel-correctness"))]
pub use runner::{
    bench_case_end, bench_case_fail, bench_case_start, bench_measure, bench_measure_with_tolerance,
    register_builtin_suites, register_suite, run_configured_suites,
};

#[cfg(any(feature = "kernel-bench", feature = "kernel-correctness"))]
pub fn exit_benchmark_vm(success: bool) -> ! {
    ActivePlatform::signal_benchmark_exit(success);
    ActivePlatform::halt()
}

#[cfg(feature = "kernel-bench")]
pub(crate) fn nearest_rank(sorted: &[u64], percent: usize) -> u64 {
    assert!(!sorted.is_empty() && (1..=100).contains(&percent));
    let rank = (sorted.len() as u128 * percent as u128).div_ceil(100) as usize;
    sorted[rank - 1]
}
