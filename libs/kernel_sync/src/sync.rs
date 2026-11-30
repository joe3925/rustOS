#[cfg(all(test, any(loom, feature = "loom")))]
use loom::model::Builder;
#[cfg(all(test, any(loom, feature = "loom")))]
use std::env::var;
#[cfg(any(loom, feature = "loom"))]
use loom::sync;
#[cfg(any(loom, feature = "loom"))]
use loom::sync::{RwLockReadGuard, RwLockWriteGuard};

#[cfg(any(loom, feature = "loom"))]
pub mod atomic {
    pub use loom::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
}

#[cfg(not(any(loom, feature = "loom")))]
pub mod atomic {
    pub use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
}

#[cfg(any(loom, feature = "loom"))]
pub struct RwLock<T>(sync::RwLock<T>);

#[cfg(any(loom, feature = "loom"))]
impl<T> RwLock<T> {
    pub fn new(value: T) -> Self {
        Self(sync::RwLock::new(value))
    }

    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        self.0.read().expect("loom rwlock poisoned")
    }

    pub fn write(&self) -> RwLockWriteGuard<'_, T> {
        self.0.write().expect("loom rwlock poisoned")
    }
}

#[cfg(not(any(loom, feature = "loom")))]
pub use spin::RwLock;

#[cfg(all(test, any(loom, feature = "loom")))]
pub fn model(f: impl Fn() + Send + Sync + 'static) {
    let mut builder = Builder::new();
    builder.max_branches = var("KERNEL_SYNC_LOOM_MAX_BRANCHES")
        .or_else(|_| var("LOOM_MAX_BRANCHES"))
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(100_000);
    builder.max_duration = None;
    builder.check(f);
}
