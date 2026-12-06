use core::ptr::{NonNull, null_mut};
use crate::sync::atomic::{AtomicPtr, Ordering};
use super::slot::TaskSlot;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub(crate) struct QueuedTask(NonNull<TaskSlot>);

unsafe impl Send for QueuedTask {}
unsafe impl Sync for QueuedTask {}

impl QueuedTask {
    #[inline]
    pub(crate) unsafe fn from_slot(slot: &'static TaskSlot) -> Self {
        Self(NonNull::from(slot))
    }

    #[inline]
    pub(crate) unsafe fn slot(self) -> &'static TaskSlot {
        unsafe { self.0.as_ref() }
    }
}

pub(crate) struct QueuedLink(AtomicPtr<TaskSlot>);

impl QueuedLink {
    pub(crate) fn new() -> Self {
        Self(AtomicPtr::new(null_mut()))
    }

    #[inline]
    pub(crate) fn load(&self, order: Ordering) -> Option<QueuedTask> {
        NonNull::new(self.0.load(order)).map(QueuedTask)
    }

    #[inline]
    pub(crate) fn store(&self, task: Option<QueuedTask>, order: Ordering) {
        self.0.store(task.map_or(null_mut(), |task| task.0.as_ptr()), order);
    }

    #[inline]
    pub(crate) fn swap(&self, task: Option<QueuedTask>, order: Ordering) -> Option<QueuedTask> {
        NonNull::new(self.0.swap(task.map_or(null_mut(), |task| task.0.as_ptr()), order)).map(QueuedTask)
    }

    #[inline]
    pub(crate) fn compare_exchange(
        &self,
        current: Option<QueuedTask>,
        new: Option<QueuedTask>,
        success: Ordering,
        failure: Ordering,
    ) -> Result<Option<QueuedTask>, Option<QueuedTask>> {
        self.0.compare_exchange(
            current.map_or(null_mut(), |task| task.0.as_ptr()),
            new.map_or(null_mut(), |task| task.0.as_ptr()),
            success,
            failure,
        ).map(|ptr| NonNull::new(ptr).map(QueuedTask))
            .map_err(|ptr| NonNull::new(ptr).map(QueuedTask))
    }
}

const _: () = assert!(size_of::<QueuedTask>() == size_of::<usize>());
const _: () = assert!(size_of::<Option<QueuedTask>>() == size_of::<usize>());
