#[cfg(all(not(any(loom, feature = "loom")), any(test, loom, feature = "loom", feature = "hosted")))]
use std::sync::PoisonError;
#[cfg(all(test, any(loom, feature = "loom")))]
use loom::model::Builder;
#[cfg(all(test, any(loom, feature = "loom")))]
use std::env::var;
#[cfg(any(loom, feature = "loom"))]
use loom::sync::MutexGuard;
#[cfg(any(loom, feature = "loom"))]
use loom::thread::yield_now;

#[cfg(any(loom, feature = "loom"))]
pub mod atomic {
    pub use loom::sync::atomic::{
        AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering, fence,
    };

}

#[cfg(not(any(loom, feature = "loom")))]
pub mod atomic {
    pub use core::sync::atomic::{
        AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering, fence,
    };
}

pub use alloc::sync::Arc;

#[cfg(not(any(loom, feature = "loom")))]
pub use spin::Mutex;

#[cfg(any(loom, feature = "loom"))]
pub struct Mutex<T>(loom::sync::Mutex<T>);

#[cfg(any(loom, feature = "loom"))]
impl<T> Mutex<T> {
    pub fn new(value: T) -> Self {
        Self(loom::sync::Mutex::new(value))
    }

    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        self.0.try_lock().ok()
    }

    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().expect("loom mutex poisoned")
    }
}

#[cfg(not(any(loom, feature = "loom")))]
pub use core::hint::spin_loop;

#[cfg(any(loom, feature = "loom"))]
#[inline]
pub fn spin_loop() {
    yield_now();
}

#[cfg(all(test, any(loom, feature = "loom")))]
const DEFAULT_LOOM_MAX_BRANCHES: usize = 10_000_000;

#[cfg(all(test, any(loom, feature = "loom")))]
fn loom_max_branches() -> usize {
    var("KERNEL_EXECUTOR_LOOM_MAX_BRANCHES")
        .or_else(|_| var("LOOM_MAX_BRANCHES"))
        .map(|v| {
            v.parse()
                .expect("invalid value for Loom max branch setting")
        })
        .unwrap_or(DEFAULT_LOOM_MAX_BRANCHES)
}

#[cfg(all(test, any(loom, feature = "loom")))]
pub(crate) fn exhaustive_model<F>(f: F)
where
    F: Fn() + Send + Sync + 'static,
{
    let mut builder = Builder::new();

    // Use full scheduler exploration for executor tests. The branch cap only
    // overrides Loom's low 1,000-branch default and can be raised for longer
    // runs with KERNEL_EXECUTOR_LOOM_MAX_BRANCHES or LOOM_MAX_BRANCHES.
    builder.max_branches = loom_max_branches();
    builder.max_duration = None;
    builder.max_permutations = None;
    builder.preemption_bound = None;

    builder.check(f);
}

#[cfg(any(loom, feature = "loom"))]
pub(crate) type SchedulerMutex<T> = Mutex<T>;

#[cfg(all(not(any(loom, feature = "loom")), not(any(test, loom, feature = "loom", feature = "hosted"))))]
pub(crate) type SchedulerMutex<T> = spin::Mutex<T>;

#[cfg(all(not(any(loom, feature = "loom")), any(test, loom, feature = "loom", feature = "hosted")))]
pub(crate) struct SchedulerMutex<T>(std::sync::Mutex<T>);

#[cfg(all(not(any(loom, feature = "loom")), any(test, loom, feature = "loom", feature = "hosted")))]
impl<T> SchedulerMutex<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(std::sync::Mutex::new(value))
    }

    pub(crate) fn try_lock(&self) -> Option<std::sync::MutexGuard<'_, T>> {
        self.0.try_lock().ok()
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
