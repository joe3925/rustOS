use core::time::Duration;
use crate::platform::{ActivePlatform, TimerPlatform};
use kernel_types::runtime;

#[repr(C)]
pub struct Stopwatch {
    inner: runtime::Stopwatch,
}

impl Stopwatch {
    #[inline(always)]
    pub fn start() -> Self {
        let freq = ActivePlatform::cycle_counter_frequency_hz();
        assert!(freq != 0, "platform cycle counter not calibrated");

        Stopwatch {
            inner: runtime::Stopwatch::new(ActivePlatform::cycle_counter(), freq),
        }
    }
    #[inline(always)]
    pub fn from_cycles(cycles: u64) -> Duration {
        let freq = ActivePlatform::cycle_counter_frequency_hz();
        assert!(freq != 0, "platform cycle counter not calibrated");

        runtime::Stopwatch::duration_from_cycles(cycles, freq)
    }
    #[inline(always)]
    pub fn reset(&mut self) {
        *self = Self::start();
    }
    #[inline(always)]
    pub fn elapsed(&self) -> Duration {
        self.inner.elapsed_at(ActivePlatform::cycle_counter())
    }
    #[inline(always)]
    pub fn elapsed_cycles(&self) -> u64 {
        ActivePlatform::cycle_counter().saturating_sub(self.inner.start_cycles())
    }

    #[inline(always)]
    pub fn elapsed_micros(&self) -> u64 {
        (self.elapsed_cycles() as u128 * 1_000_000 / self.inner.cycle_counter_frequency_hz() as u128) as u64
    }

    #[inline(always)]
    pub fn elapsed_millis(&self) -> u64 {
        (self.elapsed_cycles() as u128 * 1_000 / self.inner.cycle_counter_frequency_hz() as u128) as u64
    }

    #[inline(always)]
    pub fn elapsed_nanos(&self) -> u64 {
        (self.elapsed_cycles() as u128 * 1_000_000_000 / self.inner.cycle_counter_frequency_hz() as u128)
            as u64
    }
    #[inline(always)]
    pub fn elapsed_sec(&self) -> f64 {
        self.elapsed_cycles() as f64 / self.inner.cycle_counter_frequency_hz() as f64
    }
}
