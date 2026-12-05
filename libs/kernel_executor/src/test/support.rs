use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::Condvar;
use std::task::Wake;
use crate::global_async;
use crate::global_async::{ExecutorDomain, ExecutorDomainConfig};
use crate::platform::{ExecutorPlatform, ExecutorThreadLocal, Job};
use crate::worker_pool::{RuntimePool, WorkerPlatform};
use spin::Once;
use std::{thread, thread_local};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::available_parallelism;
use std::time::{Duration, Instant};
use threadpool::ThreadPool;
use worker_platform::StdWorkerPlatform;

extern crate std;

#[path = "worker_platform.rs"]
mod worker_platform;

const EXECUTOR_MAX_SHARDS: usize = 32;
pub(crate) const LARGE_FUTURE_THRESHOLD: usize = 480;
pub(crate) const BASELINE_FUTURE_ALIGN: usize = 8;

pub(crate) static RUNTIME_POOL: OnceLock<RuntimePool<StdWorkerPlatform>> = OnceLock::new();
static DEFAULT_DOMAIN: OnceLock<Arc<ExecutorDomain<TestExecutorPlatform>>> = OnceLock::new();
static CANCELLATION_DOMAIN: OnceLock<Arc<ExecutorDomain<TestExecutorPlatform>>> = OnceLock::new();
static BLOCKING_POOL: OnceLock<ThreadPool> = OnceLock::new();

pub enum TestExecutorPlatform {}

pub type GlobalAsyncExecutor = global_async::GlobalAsyncExecutor<TestExecutorPlatform>;

thread_local! {
    static EXECUTOR_CONTEXT: ExecutorThreadLocal<TestExecutorPlatform> = const { ExecutorThreadLocal::new() };
}

impl ExecutorPlatform for TestExecutorPlatform {
    const PERSISTENT_RUNTIME_WORKERS: bool = true;

    fn global_executor() -> &'static GlobalAsyncExecutor {
        static EXECUTOR: Once<GlobalAsyncExecutor> = Once::new();
        EXECUTOR.call_once(GlobalAsyncExecutor::new)
    }

    fn default_domain() -> &'static ExecutorDomain<Self> {
        DEFAULT_DOMAIN.get().expect("default domain not initialized").as_ref()
    }

    fn cancellation_domain() -> &'static ExecutorDomain<Self> {
        CANCELLATION_DOMAIN.get().expect("cancellation domain not initialized").as_ref()
    }

    fn with_executor_local<R>(f: impl FnOnce(&ExecutorThreadLocal<Self>) -> R) -> R {
        EXECUTOR_CONTEXT.with(f)
    }

    fn init_runtime(max_threads: usize, max_jobs: usize) {
        DEFAULT_DOMAIN.get_or_init(|| Self::global_executor().create_executor_domain(
            ExecutorDomainConfig::default(),
        ));
        CANCELLATION_DOMAIN.get_or_init(|| Self::global_executor().create_executor_domain(
            ExecutorDomainConfig::default(),
        ));
        let threads = max_threads.max(1);
        let _ = RUNTIME_POOL.set(RuntimePool::new(threads, max_jobs.max(1)));
    }

    fn init_blocking(max_threads: usize) {
        let threads = max_threads.max(1);
        let _ = BLOCKING_POOL.set(ThreadPool::new(threads));
    }

    fn submit_runtime(job: Job) -> bool {
        RUNTIME_POOL
            .get()
            .expect("runtime executor pool not initialized")
            .submit(job.f, job.a)
    }

    fn submit_blocking(job: Job) {
        BLOCKING_POOL
            .get()
            .expect("blocking executor pool not initialized")
            .execute(move || (job.f)(job.a));
    }

    fn wake_runtime_worker<const IDLE_ONLY: bool>(active: usize) -> bool {
        RUNTIME_POOL
            .get()
            .is_some_and(|pool| pool.wake(IDLE_ONLY, active))
    }

    fn wait_for_runtime_work(work_pending: impl FnOnce() -> bool) -> bool {
        RUNTIME_POOL.get().unwrap().wait(work_pending)
    }

    fn runtime_search<const START: bool>() -> bool {
        RUNTIME_POOL.get().unwrap().search::<START>()
    }

    fn submit_blocking_many(jobs: &[Job]) {
        let pool = BLOCKING_POOL
            .get()
            .expect("blocking executor pool not initialized");
        for job in jobs.iter().copied() {
            pool.execute(move || (job.f)(job.a));
        }
    }

    fn try_steal_blocking_one() -> bool {
        false
    }

    fn yield_now() {
        thread::yield_now();
    }

    fn print(string: &str) {
        std::print!("{string}");
    }

    fn in_interrupt_context() -> bool {
        false
    }
}

pub(crate) fn test_shard_count() -> usize {
    available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, EXECUTOR_MAX_SHARDS)
}

pub(crate) fn stress_task_count(multiplier: usize) -> usize {
    test_shard_count() * multiplier
}

pub(crate) fn init_threaded_runtime() {
    GlobalAsyncExecutor::global().init(test_shard_count(), 1024);
}

pub(crate) fn wait_until<F>(timeout: Duration, mut done: F)
where
    F: FnMut() -> bool,
{
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < timeout,
            "timed out waiting for executor test work to finish"
        );
        thread::yield_now();
    }
}

pub(crate) fn global_runtime_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().expect("kernel_executor test runtime lock")
}

pub(crate) fn poll_once<F: Future + Unpin>(future: &mut F, waker: &Waker) -> Poll<F::Output> {
    let mut cx = Context::from_waker(waker);
    Pin::new(future).poll(&mut cx)
}

pub(crate) struct WakeSignal {
    wakes: AtomicUsize,
    lock: Mutex<()>,
    condvar: Condvar,
}

impl WakeSignal {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            wakes: AtomicUsize::new(0),
            lock: Mutex::new(()),
            condvar: Condvar::new(),
        })
    }

    pub(crate) fn waker(self: &Arc<Self>) -> Waker {
        Waker::from(self.clone())
    }

    pub(crate) fn wake_count(&self) -> usize {
        self.wakes.load(Ordering::Acquire)
    }

    pub(crate) fn wait_for_wakes(&self, expected: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = self.lock.lock().expect("wake signal lock");

        while self.wake_count() < expected {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }

            let remaining = deadline.saturating_duration_since(now);
            let (next_guard, result) = self
                .condvar
                .wait_timeout(guard, remaining)
                .expect("wake signal condvar");
            guard = next_guard;

            if result.timed_out() && self.wake_count() < expected {
                return false;
            }
        }

        true
    }

    fn record_wake(&self) {
        let _guard = self.lock.lock().expect("wake signal lock");
        self.wakes.fetch_add(1, Ordering::AcqRel);
        self.condvar.notify_all();
    }
}

impl Wake for WakeSignal {
    fn wake(self: Arc<Self>) {
        self.record_wake();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.record_wake();
    }
}

pub(crate) struct DropMarker {
    pub(crate) drops: Arc<AtomicUsize>,
}

impl Drop for DropMarker {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::AcqRel);
    }
}


struct CountingWake(Arc<AtomicUsize>);

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

pub(crate) fn counting_waker(count: Arc<AtomicUsize>) -> Waker {
    Waker::from(Arc::new(CountingWake(count)))
}

#[cfg(any(loom, feature = "loom"))]
pub(crate) struct ModelWakeCounter {
    pub(crate) wakes: crate::sync::atomic::AtomicUsize,
}

#[cfg(any(loom, feature = "loom"))]
impl Wake for ModelWakeCounter {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::AcqRel);
    }
}
