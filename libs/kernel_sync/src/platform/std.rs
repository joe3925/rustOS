use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use crate::platform::contract::{Platform, ThreadEntry};
use crate::queues::WaitState;
use std::{thread, thread_local};
use std::thread::{Builder, Thread, park, yield_now};

static NEXT_TASK_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_WAIT_QUEUE_ID: AtomicU64 = AtomicU64::new(1);

pub struct StdTask {
    id: u64,
    wait_next: WaitState,
    thread: Thread,
}

impl StdTask {
    fn current() -> Arc<Self> {
        thread_local! {
            static CURRENT_TASK: Arc<StdTask> = Arc::new(StdTask {
                id: NEXT_TASK_ID.fetch_add(1, Ordering::Relaxed),
                wait_next: WaitState::new(0),
                thread: thread::current(),
            });
        }

        CURRENT_TASK.with(Clone::clone)
    }
}

pub enum StdPlatform {}

impl Platform for StdPlatform {
    type Task = Arc<StdTask>;

    fn allocate_wait_queue_id() -> u64 {
        NEXT_WAIT_QUEUE_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .expect("wait queue ID exhausted")
    }

    #[inline]
    fn current_task() -> Option<Self::Task> {
        Some(StdTask::current())
    }

    #[inline]
    fn task_id(task: &Self::Task) -> u64 {
        task.id
    }

    #[inline]
    fn same_task(a: &Self::Task, b: &Self::Task) -> bool {
        Arc::ptr_eq(a, b)
    }

    #[inline]
    fn mark_waiting(task: &Self::Task, wait_queue_id: u64) -> bool {
        task.wait_next.mark(wait_queue_id)
    }

    #[inline]
    fn clear_waiting(task: &Self::Task, wait_queue_id: u64) -> bool {
        task.wait_next.clear(wait_queue_id)
    }

    #[inline]
    fn is_waiting(task: &Self::Task, wait_queue_id: u64) -> bool {
        task.wait_next.is_marked(wait_queue_id)
    }

    #[inline]
    fn unpark(task: &Self::Task) {
        task.thread.unpark();
    }

    #[inline]
    fn park_current() {
        park();
    }

    fn spawn_thread(name: String, entry: ThreadEntry, context: usize, _cpu: usize) {
        Builder::new()
            .name(name)
            .spawn(move || entry(context))
            .expect("failed to spawn std sync worker");
    }

    #[inline]
    fn spin_loop() {
        yield_now();
    }
}

#[cfg(windows)]
pub type WindowsPlatform = StdPlatform;
