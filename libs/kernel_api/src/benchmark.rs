use alloc::string::String;
use kernel_sys::{
    bench_kernel_case_end, bench_kernel_case_fail, bench_kernel_case_start, bench_kernel_measure,
    bench_kernel_region_begin, bench_kernel_region_end, bench_kernel_span_begin,
    bench_kernel_submit_rip_sample, bench_kernel_suite_register, BenchSpanGuard,
};

use crate::util::get_current_cpu_id;
pub use kernel_types::benchmark::*;

#[must_use]
pub struct BenchRegion {
    handle: BenchRunHandle,
    token: u64,
}

impl Drop for BenchRegion {
    fn drop(&mut self) {
        if self.token != 0 {
            unsafe { bench_kernel_region_end(self.handle, self.token) };
        }
    }
}

#[inline]
pub fn submit_rip_sample(core: BenchCoreId, rip: u64, stack: &[u64]) {
    unsafe {
        bench_kernel_submit_rip_sample(core, rip, stack.as_ptr(), stack.len());
    }
}

#[inline]
pub fn submit_rip_sample_current_core(rip: u64, stack: &[u64]) {
    let core = BenchCoreId(get_current_cpu_id() as u16);
    submit_rip_sample(core, rip, stack);
}

#[inline]
pub fn span(tag: BenchTag) -> BenchSpanGuard {
    match unsafe { bench_kernel_span_begin(tag) } {
        Some(id) => BenchSpanGuard::enabled(id, tag),
        None => BenchSpanGuard::disabled(tag),
    }
}

/// Registers a suite with the post-boot benchmark runner.
pub fn register_suite(descriptor: BenchSuiteDescriptor) -> bool {
    unsafe { bench_kernel_suite_register(descriptor) }
}

/// Driver-facing reporter passed to a registered suite callback.
#[derive(Clone, Copy, Debug)]
pub struct SuiteContext {
    handle: BenchRunHandle,
}

impl SuiteContext {
    pub const fn new(handle: BenchRunHandle) -> Self {
        Self { handle }
    }

    pub fn start_case(&self, name: impl Into<String>) -> bool {
        unsafe { bench_kernel_case_start(self.handle, name.into()) }
    }

    pub fn region(&self, label: BenchTag, trial: usize) -> BenchRegion {
        BenchRegion {
            handle: self.handle,
            token: unsafe { bench_kernel_region_begin(self.handle, label, trial) },
        }
    }

    pub fn end_case(&self) -> bool {
        unsafe { bench_kernel_case_end(self.handle) }
    }

    pub fn fail(&self, reason: impl Into<String>) -> bool {
        unsafe { bench_kernel_case_fail(self.handle, reason.into()) }
    }

    pub fn measure(
        &self,
        metric: impl Into<String>,
        value: f64,
        unit: BenchMetricUnit,
        direction: BenchMetricDirection,
    ) -> bool {
        unsafe {
            bench_kernel_measure(self.handle, metric.into(), value, unit, direction, f64::NAN)
        }
    }

    /// Records a metric with the largest percentage regression considered acceptable.
    ///
    /// Smaller tolerances catch subtler regressions but need more independent boots to avoid
    /// noisy warnings. Stable microbenchmarks commonly use 2–5%; end-to-end I/O and scheduler
    /// benchmarks commonly need 5–10%.
    pub fn measure_with_tolerance(
        &self,
        metric: impl Into<String>,
        value: f64,
        unit: BenchMetricUnit,
        direction: BenchMetricDirection,
        tolerance_percent: f64,
    ) -> bool {
        unsafe {
            bench_kernel_measure(
                self.handle,
                metric.into(),
                value,
                unit,
                direction,
                tolerance_percent,
            )
        }
    }
}
