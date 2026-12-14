#[cfg(not(any(loom, feature = "loom")))]
use core::cell;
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
    pub use loom::sync::atomic::{AtomicBool, AtomicIsize, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

    pub trait AtomicTryUpdate<T> {
        fn try_update(&self, success: Ordering, failure: Ordering, f: impl FnMut(T) -> Option<T>) -> Result<T, T>;
    }

    impl AtomicTryUpdate<usize> for AtomicUsize {
        fn try_update(&self, success: Ordering, failure: Ordering, f: impl FnMut(usize) -> Option<usize>) -> Result<usize, usize> {
            self.fetch_update(success, failure, f)
        }
    }

    impl AtomicTryUpdate<u64> for AtomicU64 {
        fn try_update(&self, success: Ordering, failure: Ordering, f: impl FnMut(u64) -> Option<u64>) -> Result<u64, u64> {
            self.fetch_update(success, failure, f)
        }
    }
}

#[cfg(not(any(loom, feature = "loom")))]
pub mod atomic {
    pub use core::sync::atomic::{AtomicBool, AtomicIsize, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};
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
    builder.preemption_bound = var("KERNEL_SYNC_LOOM_PREEMPTION_BOUND")
        .ok().and_then(|value| value.parse().ok());
    builder.max_permutations = var("KERNEL_SYNC_LOOM_MAX_PERMUTATIONS")
        .ok().and_then(|value| value.parse().ok());
    builder.max_duration = None;
    builder.check(f);
}

#[cfg(any(loom, feature = "loom"))]
pub use loom::{cell::UnsafeCell, sync::Arc, thread::yield_now as spin_loop};
#[cfg(not(any(loom, feature = "loom")))]
pub use alloc::sync::Arc;
#[cfg(not(any(loom, feature = "loom")))]
pub use core::hint::spin_loop;
#[cfg(not(any(loom, feature = "loom")))]
pub use crossbeam_queue::SegQueue;
#[cfg(not(any(loom, feature = "loom")))]
pub use portable_atomic::AtomicU128;
#[cfg(any(loom, feature = "loom"))]
mod model;
#[cfg(any(loom, feature = "loom"))]
pub use model::{AtomicU128, SegQueue};

#[cfg(not(any(loom, feature = "loom")))]
#[repr(transparent)]
pub struct UnsafeCell<T>(cell::UnsafeCell<T>);

#[cfg(not(any(loom, feature = "loom")))]
impl<T> UnsafeCell<T> {
    pub const fn new(value: T) -> Self {
        Self(cell::UnsafeCell::new(value))
    }

    #[inline(always)]
    pub fn get(&self) -> *mut T {
        self.0.get()
    }

    #[inline(always)]
    pub fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
        f(self.0.get())
    }

    #[inline(always)]
    pub fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        f(self.0.get())
    }
}
