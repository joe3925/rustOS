use alloc::string::String;
use crate::platform;
use crate::memory::paging::stack::StackSize;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::{Task, TaskHandle};
use crate::scheduling::tls::ensure_current_thread_runtime_initialized;
use kernel_sync::{Platform, ThreadEntry, completion, locks, queues};
use kernel_sync::channels::mpmc;
use kernel_sync::channels::mpmc::{BoundedReceiver, BoundedSender, Receiver, Sender};
use kernel_sync::completion::PortPermit;
use kernel_sync::workers::thread_pool;

pub enum KernelPlatform {}

impl Platform for KernelPlatform {
    type Task = TaskHandle;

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
        platform::current_cpu_id()
    }

    #[inline]
    fn processor_count() -> usize {
        platform::processor_count()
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

    #[inline]
    fn interrupts_enabled() -> bool {
        platform::interrupts_enabled()
    }

    #[inline]
    fn disable_interrupts() {
        platform::disable_interrupts();
    }

    #[inline]
    fn enable_interrupts() {
        platform::enable_interrupts();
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
pub type BoundedWaitQueue = queues::BoundedWaitQueue<KernelPlatform>;
pub type MpmcSender<T> = Sender<KernelPlatform, T>;
pub type MpmcReceiver<T> = Receiver<KernelPlatform, T>;
pub type BoundedMpmcSender<T> = BoundedSender<KernelPlatform, T>;
pub type BoundedMpmcReceiver<T> = BoundedReceiver<KernelPlatform, T>;
pub type CompletionPort<T> = completion::CompletionPort<KernelPlatform, T>;
pub type CompletionPortPermit<T> = PortPermit<KernelPlatform, T>;
pub type ThreadPool = thread_pool::ThreadPool<KernelPlatform>;
pub type BoundedThreadPool = thread_pool::BoundedThreadPool<KernelPlatform>;
pub type IrqSafeMutex<T> = locks::IrqSafeMutex<KernelPlatform, T>;
pub type IrqSafeRwLock<T> = locks::IrqSafeRwLock<KernelPlatform, T>;

#[inline]
pub fn mpmc_channel<T>() -> (MpmcSender<T>, MpmcReceiver<T>) {
    mpmc::mpmc_channel::<KernelPlatform, T>()
}

#[inline]
pub fn bounded_mpmc_channel<T>(
    capacity: usize,
    max_consumers: usize,
) -> (BoundedMpmcSender<T>, BoundedMpmcReceiver<T>) {
    mpmc::bounded_mpmc_channel::<KernelPlatform, T>(capacity, max_consumers)
}
