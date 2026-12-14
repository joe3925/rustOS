use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};
use crate::platform::{ActivePlatform, CpuPlatform};
use crate::memory::paging::stack::StackSize;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::{Task, TaskHandle};
use crate::scheduling::tls::ensure_current_thread_runtime_initialized;
use kernel_sync::{Platform, ThreadEntry, completion, queues};
use kernel_sync::channels::mpmc;
use kernel_sync::channels::mpmc::{BoundedReceiver, BoundedSender, Receiver, Sender};
use kernel_sync::completion::PortPermit;
use kernel_sync::workers::thread_pool;

pub enum KernelPlatform {}

static NEXT_WAIT_QUEUE_ID: AtomicU64 = AtomicU64::new(1);

impl Platform for KernelPlatform {
    type Task = TaskHandle;

    fn allocate_wait_queue_id() -> u64 {
        NEXT_WAIT_QUEUE_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .expect("wait queue ID exhausted")
    }

    #[inline]
    fn current_task() -> Option<Self::Task> {
        scheduler().get_local_current_task()
    }

    #[inline]
    fn task_id(task: &Self::Task) -> u64 {
        task.task_id()
    }

    #[inline]
    fn same_task(a: &Self::Task, b: &Self::Task) -> bool {
        TaskHandle::ptr_eq(a, b)
    }

    #[inline]
    fn current_cpu_id() -> usize {
        ActivePlatform::current_cpu_id()
    }

    #[inline]
    fn processor_count() -> usize {
        ActivePlatform::processor_count()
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
        scheduler().unpark(task);
    }

    #[inline]
    fn park_current() {
        scheduler().park_current();
    }

    fn spawn_thread(name: String, entry: ThreadEntry, context: usize, cpu: usize) {
        let task = Task::new_kernel_mode(entry, context, StackSize::Tiny, name, 0);
        scheduler().add_task_on(task, Some(cpu));
    }

    #[inline]
    fn prepare_blocking_worker() {
        ensure_current_thread_runtime_initialized();
    }
}

pub type WaitQueue = queues::WaitQueue<KernelPlatform>;
pub type SlotWaitQueue = queues::SlotWaitQueue<KernelPlatform>;
pub type MpmcSender<T> = Sender<KernelPlatform, T>;
pub type MpmcReceiver<T> = Receiver<KernelPlatform, T>;
pub type BoundedMpmcSender<T> = BoundedSender<KernelPlatform, T>;
pub type BoundedMpmcReceiver<T> = BoundedReceiver<KernelPlatform, T>;
pub type CompletionPort<T> = completion::CompletionPort<KernelPlatform, T>;
pub type CompletionPortPermit<T> = PortPermit<KernelPlatform, T>;
pub type ThreadPool = thread_pool::ThreadPool<KernelPlatform>;
pub type BoundedThreadPool = thread_pool::BoundedThreadPool<KernelPlatform>;

#[inline]
pub fn mpmc_channel<T>() -> (MpmcSender<T>, MpmcReceiver<T>) {
    mpmc::mpmc_channel::<KernelPlatform, T>()
}

#[inline]
pub fn bounded_mpmc_channel<T>(
    capacity: usize,
    receiver_block_slots: usize,
) -> (BoundedMpmcSender<T>, BoundedMpmcReceiver<T>) {
    mpmc::bounded_mpmc_channel::<KernelPlatform, T>(capacity, receiver_block_slots)
}
