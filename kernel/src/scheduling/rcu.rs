use alloc::boxed::Box;
#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use core::cell::UnsafeCell;
use core::marker::PhantomData;
#[cfg(target_arch = "x86_64")]
use core::mem::offset_of;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use crossbeam_epoch::{Collector, Guard};
use crossbeam_queue::SegQueue;
use spin::Once;
#[cfg(target_arch = "aarch64")]
use crate::platform::{ActivePlatform, CpuPlatform, InterruptPlatform};
#[cfg(target_arch = "x86_64")]
use crate::structs::per_cpu::PerCpu;
use super::scheduler::wake_reaper;

pub(super) static DOMAIN: Once<Collector> = Once::new();
static RETIRED: SegQueue<Retired> = SegQueue::new();
static PENDING: AtomicUsize = AtomicUsize::new(0);

struct Retired(*mut dyn Send);

unsafe impl Send for Retired {}

impl Drop for Retired {
    fn drop(&mut self) {
        unsafe { drop(Box::from_raw(self.0)) };
        PENDING.fetch_sub(1, Ordering::Release);
    }
}

pub(crate) struct CpuReader {
    depth: AtomicUsize,
    participant: UnsafeCell<Guard>,
}

unsafe impl Send for CpuReader {}
unsafe impl Sync for CpuReader {}

#[cfg(target_arch = "x86_64")]
const DEPTH: usize = offset_of!(PerCpu, rcu) + offset_of!(CpuReader, depth);

impl CpuReader {
    pub(crate) fn new() -> Self {
        Self {
            depth: AtomicUsize::new(0),
            participant: UnsafeCell::new(DOMAIN.call_once(Collector::new).register().pin()),
        }
    }

    #[inline(always)]
    pub(super) fn active(&self) -> bool {
        self.depth.load(Ordering::Relaxed) != 0
    }

    #[inline]
    pub(super) unsafe fn quiescent(&self) {
        unsafe { (*self.participant.get()).repin() };
    }
}

#[must_use]
pub(crate) struct ReadGuard(PhantomData<*const ()>);

impl ReadGuard {
    #[inline(always)]
    pub(crate) fn new() -> Self {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!("inc qword ptr gs:[{offset}]", offset = const DEPTH, options(nostack));
        }
        #[cfg(target_arch = "aarch64")]
        ActivePlatform::with_interrupts_disabled(|| {
            let depth = &ActivePlatform::current_percpu().rcu.depth;
            depth.store(depth.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
        });
        Self(PhantomData)
    }
}

impl Drop for ReadGuard {
    #[inline(always)]
    fn drop(&mut self) {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!("dec qword ptr gs:[{offset}]", offset = const DEPTH, options(nostack));
        }
        #[cfg(target_arch = "aarch64")]
        {
            let depth = &ActivePlatform::current_percpu().rcu.depth;
            depth.store(depth.load(Ordering::Relaxed) - 1, Ordering::Release);
        }
    }
}

#[derive(Debug)]
pub(crate) struct Rcu<T: Send + Sync + 'static>(AtomicPtr<T>);

impl<T: Send + Sync> Rcu<T> {
    pub(crate) const fn empty() -> Self {
        Self(AtomicPtr::new(null_mut()))
    }

    #[inline(always)]
    pub(crate) fn get<'a>(&'a self, _: &'a ReadGuard) -> Option<&'a T> {
        unsafe { self.0.load(Ordering::Acquire).as_ref() }
    }

    pub(crate) fn replace(&self, next: Option<Box<T>>) {
        let old = self.0.swap(next.map_or(null_mut(), Box::into_raw), Ordering::AcqRel);
        if !old.is_null() {
            let first = PENDING.fetch_add(1, Ordering::Release) == 0;
            RETIRED.push(Retired(old));
            if first {
                wake_reaper();
            }
        }
    }
}

impl<T: Send + Sync> Drop for Rcu<T> {
    fn drop(&mut self) {
        let ptr = *self.0.get_mut();
        if !ptr.is_null() {
            unsafe { drop(Box::from_raw(ptr)) };
        }
    }
}

pub(super) fn pending() -> bool {
    PENDING.load(Ordering::Acquire) != 0
}

pub(super) unsafe fn collect(guard: &mut Guard) -> bool {
    guard.repin();
    for _ in 0..256 {
        let Some(entry) = RETIRED.pop() else { break };
        guard.defer(move || drop(entry));
    }
    guard.flush();
    !RETIRED.is_empty()
}
