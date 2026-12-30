use core::cell::{Cell, RefCell};
use core::marker::PhantomData;
use core::ptr::null;
use crate::domain::{BatchSlot, ExecutorDomain};
use crate::global_async::{BatchExit, GlobalAsyncExecutor, Suspend, WorkerShared};
use crate::growable_slab::SlabHandle;
use crate::runtime::PortTaskGroup;
use crate::runtime::slab::slot::TaskSlot;
use crate::runtime::slab::ptr::decode_slab_task_ptr;
use crate::sync::atomic::Ordering;

pub use kernel_sync::workers::thread_pool::{Job, JobFn};

pub(crate) const POLL_NOTIFIED: usize = 1usize << (usize::BITS - 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CurrentExecutorContext {
    pub task_id: usize,
    pub domain_id: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct SlabCacheEntry {
    pub handle: SlabHandle,
    pub slot: *const (),
}

pub(crate) struct SlabCache {
    pub owner: *const (),
    pub entries: [SlabCacheEntry; 8],
    pub len: usize,
    pub flush: Option<unsafe fn(*const (), &mut [SlabCacheEntry])>,
}

impl SlabCache {
    pub(crate) fn clear(&mut self) {
        if let Some(flush) = self.flush.take() {
            unsafe { flush(self.owner, &mut self.entries[..self.len]) };
            self.len = 0;
            self.owner = null();
        }
    }

    pub const fn new() -> Self {
        Self {
            owner: null(),
            entries: [SlabCacheEntry {
                handle: SlabHandle {
                    shard: 0,
                    local_index: 0,
                    generation: 0,
                },
                slot: null(),
            }; 8],
            len: 0,
            flush: None,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum PollContext {
    Task(CurrentExecutorContext),
    Caller(CallerActivation),
}

#[derive(Clone, Copy)]
pub(crate) struct CallerActivation {
    pub domain_id: u64,
    pub slot: &'static TaskSlot,
    pub group: *const PortTaskGroup,
}

impl CallerActivation {
    pub(crate) fn activate<E: ExecutorPlatform>(&self, tls: &ExecutorThreadLocal<E>) -> CurrentExecutorContext {
        let task_id = self.slot.task_id.load(Ordering::Relaxed) as usize;
        let (_, _, generation) = decode_slab_task_ptr(task_id).expect("invalid caller task");
        let context = CurrentExecutorContext { task_id, domain_id: self.domain_id };
        tls.current.set(Some(PollContext::Task(context)));
        self.slot.arm_caller(generation);
        if !unsafe { &*self.group }.publish(self.slot) && self.slot.request_abort() {
            self.slot.record_wake();
        }
        context
    }
}

pub struct ExecutorThreadLocal<E: ExecutorPlatform> {
    pub(crate) current: Cell<Option<PollContext>>,
    pub(crate) current_wake: Cell<usize>,
    pub(crate) worker: Cell<*const WorkerShared>,
    pub(crate) batch: Cell<*const BatchSlot>,
    pub(crate) active_domain: Cell<*const ExecutorDomain<E>>,
    pub(crate) ready_cursor: Cell<usize>,
    pub(crate) allocation_cursor: Cell<usize>,
    pub(crate) caches: RefCell<[SlabCache; 1]>,
}

impl<E: ExecutorPlatform> ExecutorThreadLocal<E> {
    pub const fn new() -> Self {
        Self {
            current: Cell::new(None),
            current_wake: Cell::new(0),
            worker: Cell::new(null()),
            batch: Cell::new(null()),
            active_domain: Cell::new(null()),
            ready_cursor: Cell::new(0),
            allocation_cursor: Cell::new(0),
            caches: RefCell::new([const { SlabCache::new() }; 1]),
        }
    }
}

pub(crate) fn with_executor_local<E: ExecutorPlatform, R>(
    f: impl FnOnce(&ExecutorThreadLocal<E>) -> R,
) -> R {
    E::with_executor_local(f)
}

pub(crate) struct ExecutorBatchGuard<E: ExecutorPlatform> {
    pub previous_batch: *const BatchSlot,
    pub previous_domain: *const ExecutorDomain<E>,
}

impl<E: ExecutorPlatform> Drop for ExecutorBatchGuard<E> {
    fn drop(&mut self) {
        GlobalAsyncExecutor::<E>::global().release_local_batch::<BatchExit>();
        with_executor_local::<E, _>(|tls| {
            tls.active_domain.set(self.previous_domain);
            tls.batch.set(self.previous_batch);
        });
    }
}

pub(crate) struct ExecutorSuspendGuard<E: ExecutorPlatform> {
    worker: *const WorkerShared,
    domain: *const ExecutorDomain<E>,
}

impl<E: ExecutorPlatform> ExecutorSuspendGuard<E> {
    pub(crate) fn enter() -> Self {
        GlobalAsyncExecutor::<E>::global().release_local_batch::<Suspend>();
        with_executor_local::<E, _>(|tls| Self {
            worker: tls.worker.replace(null()),
            domain: tls.active_domain.replace(null()),
        })
    }
}

impl<E: ExecutorPlatform> Drop for ExecutorSuspendGuard<E> {
    fn drop(&mut self) {
        with_executor_local::<E, _>(|tls| {
            tls.worker.set(self.worker);
            tls.active_domain.set(self.domain);
        });
    }
}

pub fn current_executor_context<E: ExecutorPlatform>() -> Option<CurrentExecutorContext> {
    with_executor_local::<E, _>(|tls| match tls.current.get()? {
        PollContext::Task(context) => Some(context),
        PollContext::Caller(caller) => Some(caller.activate(tls)),
    })
}

pub struct CurrentExecutorContextGuard<E: ExecutorPlatform> {
    _platform: PhantomData<fn() -> E>,
    previous: Option<CurrentExecutorContext>,
}

impl<E: ExecutorPlatform> CurrentExecutorContextGuard<E> {
    pub fn enter(context: CurrentExecutorContext) -> Self {
        let previous = current_executor_context::<E>();
        with_executor_local::<E, _>(|tls| tls.current.set(Some(PollContext::Task(context))));

        Self {
            previous,
            _platform: PhantomData,
        }
    }
}

impl<E: ExecutorPlatform> Drop for CurrentExecutorContextGuard<E> {
    fn drop(&mut self) {
        with_executor_local::<E, _>(|tls| tls.current.set(self.previous.map(PollContext::Task)));
    }
}

pub(crate) struct PollContextGuard<'a, E: ExecutorPlatform> {
    pub(crate) local: &'a ExecutorThreadLocal<E>,
    pub(crate) previous: Option<PollContext>,
    pub(crate) previous_wake: usize,
}

impl<E: ExecutorPlatform> Drop for PollContextGuard<'_, E> {
    fn drop(&mut self) {
        self.local.current.set(self.previous);
        self.local.current_wake.set(self.previous_wake);
    }
}

pub trait ExecutorPlatform: Sized + Send + Sync + 'static {
    const PERSISTENT_RUNTIME_WORKERS: bool = false;

    #[cfg(not(any(test, loom, feature = "loom", feature = "hosted")))]
    fn scheduler_time_ns() -> u64;

    #[cfg(any(test, loom, feature = "loom", feature = "hosted"))]
    fn scheduler_time_ns() -> u64 {
        static ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        ORIGIN.get_or_init(std::time::Instant::now).elapsed().as_nanos() as u64
    }

    fn global_executor() -> &'static GlobalAsyncExecutor<Self>;
    fn default_domain() -> &'static ExecutorDomain<Self>;
    fn cancellation_domain() -> &'static ExecutorDomain<Self>;
    fn with_executor_local<R>(f: impl FnOnce(&ExecutorThreadLocal<Self>) -> R) -> R;
    fn init_runtime(max_threads: usize, max_jobs: usize);
    fn init_blocking(max_threads: usize);
    fn submit_runtime(job: Job) -> bool;
    fn wake_runtime_worker<const IDLE_ONLY: bool>(_active: usize) -> bool {
        false
    }
    fn wait_for_runtime_work(_work_pending: impl FnOnce() -> bool) -> bool {
        false
    }
    fn runtime_search<const START: bool>() -> bool { false }

    fn submit_blocking(job: Job);
    fn submit_blocking_many(jobs: &[Job]);
    fn try_steal_blocking_one() -> bool;
    fn yield_now();
    fn print(string: &str);
    #[cfg_attr(irq_check, irq::context)]
    fn in_interrupt_context() -> bool;
}
