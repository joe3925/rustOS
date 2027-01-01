use crate::domain::{
    BATCH_EMPTY, BATCH_OWNED, DEFAULT_GLOBAL_INTERVAL, GLOBAL_POLL_BUDGET_NS, Injection,
};
use crate::platform::{
    ExecutorBatchGuard, ExecutorPlatform, ExecutorThreadLocal, Job, SlabCache, with_executor_local,
};
use crate::runtime::blocking::BlockingRegistry;
use crate::runtime::operations::{drain_retired_block_on_states, has_retired_block_on_states};
use crate::runtime::slab::config::SlabConfig;
use crate::runtime::slab::ptr::{decode_slab_task_ptr, poll_slab_task};
use crate::runtime::slab::queued::QueuedTask;
use crate::runtime::slab::slot::TaskSlot;
use crate::runtime::slab::task_slab::{TaskTable, get_task_table, init_task_table};
use crate::steal_queue::StealQueue;
use crate::sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence};
use crate::sync::{Arc, Mutex};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::hint::spin_loop;
use core::iter::{from_fn, once};
use core::marker::PhantomData;
use core::mem::replace;
use core::ptr::{eq, from_ref, null};
use core::sync::atomic;
#[cfg(any(loom, feature = "loom"))]
use kernel_sync::AtomicTryUpdate;
use kernel_sync::completion::TaskToken;
use spin::Once;

pub use crate::domain::{
    DestroyExecutorDomainError, DestroyExecutorDomainResult, ExecutorDomain, ExecutorDomainConfig,
    ExecutorDomainId, ExecutorDomainInfo, ExecutorDomainState, ExecutorDomainTable,
};

#[repr(align(64))]
pub(crate) struct CacheAligned(pub(crate) AtomicUsize);

pub(crate) trait EnqueuePolicy {
    const SPAWN: bool;
    const PREFER_SHARED_QUEUE: bool;
    const YIELD: bool;
}

pub(crate) struct SpawnLocal;
pub(crate) struct SpawnShared;
pub(crate) struct Wake;
pub(crate) struct Yield;

impl EnqueuePolicy for SpawnLocal {
    const SPAWN: bool = true;
    const PREFER_SHARED_QUEUE: bool = false;
    const YIELD: bool = false;
}
impl EnqueuePolicy for SpawnShared {
    const SPAWN: bool = true;
    const PREFER_SHARED_QUEUE: bool = true;
    const YIELD: bool = false;
}
impl EnqueuePolicy for Wake {
    const SPAWN: bool = false;
    const PREFER_SHARED_QUEUE: bool = false;
    const YIELD: bool = false;
}
impl EnqueuePolicy for Yield {
    const SPAWN: bool = false;
    const PREFER_SHARED_QUEUE: bool = false;
    const YIELD: bool = true;
}

pub(crate) trait ReleasePolicy {
    const CHECK_IRQ: bool;
    const NOTIFY: bool;
}
pub(crate) struct WorkerExit;
pub(crate) struct BatchExit;
pub(crate) struct Suspend;

impl ReleasePolicy for WorkerExit {
    const CHECK_IRQ: bool = false;
    const NOTIFY: bool = true;
}
impl ReleasePolicy for BatchExit {
    const CHECK_IRQ: bool = false;
    const NOTIFY: bool = false;
}
impl ReleasePolicy for Suspend {
    const CHECK_IRQ: bool = true;
    const NOTIFY: bool = true;
}

const MAX_SHARDS: usize = 32;
const MAX_LOCAL_RUNS: u8 = 3;

#[repr(align(64))]
pub(crate) struct WorkerShared {
    claimed: AtomicBool,
}

struct WorkerGuard<'a, E: ExecutorPlatform> {
    worker: Option<&'a WorkerShared>,
    previous: *const WorkerShared,
    previous_caches: Option<[SlabCache; 1]>,
    _platform: PhantomData<fn() -> E>,
}

impl<E: ExecutorPlatform> Drop for WorkerGuard<'_, E> {
    fn drop(&mut self) {
        GlobalAsyncExecutor::<E>::global().release_local_batch::<WorkerExit>();
        with_executor_local::<E, _>(|tls| {
            let mut caches = tls.caches.borrow_mut();
            for cache in &mut *caches {
                cache.clear();
            }
            if let Some(previous) = self.previous_caches.take() {
                *caches = previous;
            }
            tls.worker.set(self.previous);
        });
        if let Some(worker) = self.worker {
            worker.claimed.store(false, Ordering::Release);
        }
    }
}

pub(crate) struct ExecutorRuntime<E: ExecutorPlatform> {
    pub(crate) domains: ExecutorDomainTable<E>,
    workers: Box<[WorkerShared]>,
}

impl<E: ExecutorPlatform> ExecutorRuntime<E> {
    fn new(cpu_count: usize) -> Self {
        Self {
            domains: ExecutorDomainTable::<E>::new(cpu_count),
            workers: (0..cpu_count)
                .map(|_| WorkerShared {
                    claimed: AtomicBool::new(false),
                })
                .collect(),
        }
    }
}

pub struct GlobalAsyncExecutor<E: ExecutorPlatform> {
    runtime: Once<ExecutorRuntime<E>>,
    pub(crate) task_table: Once<TaskTable<E>>,
    pub(crate) retired_block_on_states: atomic::AtomicUsize,
    pub(crate) blocking_tasks: Mutex<BlockingRegistry>,
    active_pumps: CacheAligned,
    max_pumps: CacheAligned,
}

impl<E: ExecutorPlatform> GlobalAsyncExecutor<E> {
    pub fn new() -> Self {
        Self {
            runtime: Once::new(),
            active_pumps: CacheAligned(AtomicUsize::new(0)),
            max_pumps: CacheAligned(AtomicUsize::new(0)),
            task_table: Once::new(),
            retired_block_on_states: atomic::AtomicUsize::new(0),
            blocking_tasks: Mutex::new(BlockingRegistry {
                entries: Vec::new(),
                next_free: 0,
            }),
        }
    }

    pub fn global() -> &'static Self {
        E::global_executor()
    }

    pub fn init(&self, shards: usize, initial_task_capacity: usize) {
        let shards = shards.clamp(1, MAX_SHARDS);

        init_task_table::<E>(SlabConfig::new(
            initial_task_capacity,
        ));

        self.runtime.call_once(|| ExecutorRuntime::<E>::new(shards));

        E::init_blocking(shards);
        E::init_runtime(shards, shards);

        self.max_pumps.0.store(shards, Ordering::Release);
        fence(Ordering::SeqCst);

        if self.has_runnable_tasks(None) {
            self.try_schedule::<false>();
        } else if get_task_table::<E>().has_retired() || has_retired_block_on_states::<E>() {
            self.try_schedule::<true>();
        }
    }

    #[inline]
    pub(crate) fn runtime(&self) -> &ExecutorRuntime<E> {
        self.runtime
            .get()
            .expect("global async executor not initialized")
    }

    #[inline(never)]
    pub(crate) fn enqueue_task_to_executor_domain<P: EnqueuePolicy>(
        &self,
        domain_id: ExecutorDomainId,
        task_id: TaskToken,
        slot: &'static TaskSlot,
    ) {
        let accepted = self
            .with_executor_domain(
                domain_id,
                #[inline(always)]
                |domain, tls| {
                    self.enqueue_task::<P>(domain, tls, slot);
                    true
                },
            )
            .unwrap_or(false);
        if !accepted {
            if let Some((shard, local, generation)) = decode_slab_task_ptr(task_id.raw()) {
                get_task_table::<E>().decrement_ref::<false>(shard, local, generation);
            }
        }
    }

    #[inline(always)]
    pub(crate) fn enqueue_task<P: EnqueuePolicy>(
        &self,
        domain: &ExecutorDomain<E>,
        tls: &ExecutorThreadLocal<E>,
        slot: &'static TaskSlot,
    ) {
        let mut queued_slot = unsafe { QueuedTask::from_slot(slot) };
        let local = if (P::SPAWN || !E::in_interrupt_context())
            && eq(tls.active_domain.get(), domain)
            && let Some(owned) = unsafe { tls.batch.get().as_ref() }
        {
            let batch = unsafe { &mut *owned.batch.get() };
            if !P::YIELD
                && batch.local_runs < MAX_LOCAL_RUNS
                && (!P::SPAWN
                    || !P::PREFER_SHARED_QUEUE
                    || domain.batches.len() == 1
                    || batch.global_interval >= DEFAULT_GLOBAL_INTERVAL)
            {
                let Some(displaced) = batch.local_task.replace(queued_slot) else {
                    return;
                };
                queued_slot = displaced;
            }
            let queued = unsafe {
                owned
                    .spawned
                    .push_or_overflow(queued_slot, |tasks| self.inject_tasks(domain, tasks, false))
            };
            let workers = self.worker_count();
            Some(
                workers > 1
                    && (!P::SPAWN
                        || !E::PERSISTENT_RUNTIME_WORKERS
                        || queued.is_none_or(|count| count < workers)),
            )
        } else {
            None
        };
        if let Some(notify) = local {
            if notify {
                self.try_schedule::<false>();
            }
            return;
        }
        self.inject_task(domain, queued_slot);
        self.try_schedule::<false>();
    }

    #[inline]
    pub(crate) fn with_executor_domain<R>(
        &self,
        domain_id: ExecutorDomainId,
        f: impl FnOnce(&ExecutorDomain<E>, &ExecutorThreadLocal<E>) -> R,
    ) -> Option<R> {
        with_executor_local::<E, _>(|tls| {
            if !E::in_interrupt_context() {
                if let Some(domain) = unsafe { tls.active_domain.get().as_ref() }
                    && domain.id() == domain_id
                {
                    return Some(f(domain, tls));
                }
            }
            let domain = self.runtime().domains.borrow_executor_domain(domain_id)?;
            Some(f(&domain, tls))
        })
    }

    pub(crate) fn release_local_batch<P: ReleasePolicy>(&self) {
        if P::CHECK_IRQ && E::in_interrupt_context() {
            return;
        }
        let owned = with_executor_local::<E, _>(|tls| {
            let domain = tls.active_domain.get();
            let slot = tls.batch.replace(null());
            unsafe { slot.as_ref().zip(domain.as_ref()) }
        });
        let Some((owned, domain)) = owned else {
            return;
        };
        let batch = unsafe { &mut *owned.batch.get() };
        if let Some(task) = batch.local_task.take() {
            self.inject_task(domain, task);
        }
        if batch.local_chain.is_some() {
            let mut tail = from_fn(|| {
                let task = batch.local_chain?;
                batch.local_chain = unsafe { task.slot() }.ready_next.load(Ordering::Relaxed);
                Some(task)
            });
            self.inject_tasks(domain, &mut tail, true);
        }
        batch.local_runs = 0;
        owned.state.store(BATCH_EMPTY, Ordering::Release);
        if P::NOTIFY && self.has_runnable_tasks(None) {
            self.try_schedule::<false>();
        }
    }

    #[inline]
    fn publish_injection(&self, domain: &ExecutorDomain<E>, inject: &Injection) {
        let was_empty = domain.inject_len.load(Ordering::Relaxed) == 0;
        domain.inject_len.store(inject.len, Ordering::Release);
        if was_empty && inject.len != 0 {
            self.runtime().domains.mark_ready(domain.id());
        }
    }

    #[inline(always)]
    pub(crate) fn inject_chain(
        &self,
        domain: &ExecutorDomain<E>,
        first: QueuedTask,
        last: QueuedTask,
        count: usize,
        prefer_local: bool,
    ) {
        let mut inject = domain.inject.lock();
        self.import_incoming(domain, &mut inject);
        if let Some(previous) = inject.tail {
            unsafe { previous.slot() }
                .ready_next
                .store(Some(first), Ordering::Relaxed);
        } else {
            inject.head = Some(first);
            if prefer_local && count > 1 {
                inject.local_prefix = Some((last, count));
            }
        }
        inject.tail = Some(last);
        inject.len += count;
        self.publish_injection(domain, &inject);
    }

    #[inline(always)]
    fn inject_tasks<I: Iterator<Item = QueuedTask>>(
        &self,
        domain: &ExecutorDomain<E>,
        tasks: &mut I,
        prefer_local: bool,
    ) {
        let Some(first) = tasks.next() else {
            return;
        };
        if !E::in_interrupt_context() {
            let mut tail = unsafe { first.slot() };
            let mut count = 1;
            for task in tasks {
                tail.ready_next.store(Some(task), Ordering::Relaxed);
                tail = unsafe { task.slot() };
                count += 1;
            }
            tail.ready_next.store(None, Ordering::Relaxed);
            let last = unsafe { QueuedTask::from_slot(tail) };
            self.inject_chain(domain, first, last, count, prefer_local);
            return;
        }
        let tail = unsafe { first.slot() };
        let mut reversed = Some(first);
        for task in tasks {
            let slot = unsafe { task.slot() };
            slot.ready_next.store(reversed, Ordering::Relaxed);
            reversed = Some(task);
        }
        let mut head = domain.incoming.load(Ordering::Relaxed);
        loop {
            tail.ready_next.store(head, Ordering::Relaxed);
            match domain.incoming.compare_exchange(
                head,
                reversed,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => head = actual,
            }
        }
        self.runtime().domains.mark_ready(domain.id());
    }

    #[inline(always)]
    fn import_incoming(&self, domain: &ExecutorDomain<E>, inject: &mut Injection) {
        let mut current = if domain.incoming.load(Ordering::Relaxed).is_some() {
            domain.incoming.swap(None, Ordering::Acquire)
        } else {
            None
        };
        let tail = current;
        let mut reversed = None;
        while let Some(queued) = current {
            let slot = unsafe { queued.slot() };
            let next = slot.ready_next.load(Ordering::Relaxed);
            slot.ready_next.store(reversed, Ordering::Relaxed);
            reversed = current;
            current = next;
            inject.len += 1;
        }
        if let Some(tail) = tail {
            if let Some(previous) = inject.tail {
                unsafe { previous.slot() }
                    .ready_next
                    .store(reversed, Ordering::Relaxed);
            } else {
                inject.head = reversed;
            }
            inject.tail = Some(tail);
        }
    }

    #[inline(never)]
    fn inject_task(&self, domain: &ExecutorDomain<E>, task: QueuedTask) {
        let interrupt = E::in_interrupt_context();
        let inject = if interrupt {
            domain
                .inject
                .try_lock()
                .filter(|_| domain.incoming.load(Ordering::Acquire).is_none())
        } else {
            Some(domain.inject.lock())
        };
        if let Some(mut inject) = inject {
            if !interrupt {
                self.import_incoming(domain, &mut inject);
            }
            let slot = unsafe { task.slot() };
            slot.ready_next.store(None, Ordering::Relaxed);
            if let Some(tail) = inject.tail {
                unsafe { tail.slot() }
                    .ready_next
                    .store(Some(task), Ordering::Relaxed);
            } else {
                inject.head = Some(task);
            }
            inject.tail = Some(task);
            inject.len += 1;
            self.publish_injection(domain, &inject);
        } else {
            self.inject_tasks(domain, &mut once(task), false);
        }
    }

    #[inline(never)]
    fn take_injected(
        &self,
        domain: &ExecutorDomain<E>,
        local: &StealQueue<256>,
        chain: &mut Option<QueuedTask>,
        limit: usize,
    ) -> Option<QueuedTask> {
        if domain.inject_len.load(Ordering::Acquire) == 0
            && domain.incoming.load(Ordering::Acquire).is_none()
        {
            return None;
        }
        {
            let mut inject = domain.inject.lock();
            self.import_incoming(domain, &mut inject);
            if let Some((tail, count)) = inject.local_prefix.take()
                && (limit > 1 || !local.has_work())
            {
                debug_assert!(chain.is_none());
                let first = inject.head.unwrap();
                let first_slot = unsafe { first.slot() };
                *chain = first_slot.ready_next.load(Ordering::Relaxed);
                first_slot.ready_next.store(None, Ordering::Relaxed);
                let last = unsafe { tail.slot() };
                inject.head = last.ready_next.load(Ordering::Relaxed);
                last.ready_next.store(None, Ordering::Relaxed);
                inject.len -= count;
                if inject.len == 0 {
                    inject.tail = None;
                }
                self.publish_injection(domain, &inject);
                return Some(first);
            }
            let count = if limit > 1 {
                (inject.len / domain.batches.len() + 1)
                    .min(limit)
                    .min(inject.len)
            } else {
                limit.min(inject.len)
            };
            let mut first = None;
            for index in 0..count {
                let task = inject.head.expect("missing injected task");
                let slot = unsafe { task.slot() };
                inject.head = slot.ready_next.load(Ordering::Relaxed);
                slot.ready_next.store(None, Ordering::Relaxed);
                inject.len -= 1;
                if index == 0 {
                    first = Some(task);
                } else {
                    assert!(
                        unsafe { local.push(task) },
                        "injection batch exceeded local capacity"
                    );
                }
            }
            if inject.len == 0 {
                inject.tail = None;
            }
            self.publish_injection(domain, &inject);
            first
        }
    }

    pub fn create_executor_domain(&self, config: ExecutorDomainConfig) -> Arc<ExecutorDomain<E>> {
        self.runtime().domains.create_executor_domain(config)
    }

    pub fn worker_count(&self) -> usize {
        self.max_pumps.0.load(Ordering::Acquire)
    }

    pub fn destroy_executor_domain(
        &self,
        domain_id: ExecutorDomainId,
    ) -> Result<DestroyExecutorDomainResult, DestroyExecutorDomainError> {
        self.runtime().domains.destroy_executor_domain(domain_id)
    }

    pub fn get_executor_domain(
        &self,
        domain_id: ExecutorDomainId,
    ) -> Option<Arc<ExecutorDomain<E>>> {
        self.runtime().domains.get_executor_domain(domain_id)
    }

    fn has_runnable_tasks(&self, cached: Option<&ExecutorDomain<E>>) -> bool {
        self.runtime.get().is_some_and(|runtime| {
            if let Some(domain) = cached
                && domain.state() == ExecutorDomainState::Active
            {
                if domain.has_queued_work() {
                    return true;
                }
                if !runtime.domains.has_competition(domain.id()) {
                    return false;
                }
            }
            let mut ready = false;
            runtime.domains.visit_ready(|_| {
                ready = true;
                false
            });
            ready
        })
    }

    pub(crate) fn try_schedule<const IDLE_ONLY: bool>(&self) {
        if IDLE_ONLY {
            fence(Ordering::SeqCst);
        }
        if E::PERSISTENT_RUNTIME_WORKERS
            && E::wake_runtime_worker::<IDLE_ONLY>(self.active_pumps.0.load(Ordering::Acquire))
        {
            return;
        }
        let mut max = self.max_pumps.0.load(Ordering::Acquire);
        if max == 0 {
            fence(Ordering::SeqCst);
            max = self.max_pumps.0.load(Ordering::Acquire);
        }

        let reserved = self
            .active_pumps
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < max && (!IDLE_ONLY || active == 0)).then_some(active + 1)
            })
            .is_ok();

        if !reserved {
            return;
        }

        if !E::submit_runtime(Job {
            f: pump_trampoline::<E>,
            a: 0,
        }) {
            self.active_pumps.0.fetch_sub(1, Ordering::AcqRel);
            return;
        }
    }

    #[inline]
    fn exit_pump(&self) {
        self.active_pumps.0.fetch_sub(1, Ordering::AcqRel);
    }

    fn pump(&self) {
        self.release_local_batch::<WorkerExit>();
        let task_table = get_task_table::<E>();
        let worker = self
            .runtime()
            .workers
            .iter()
            .enumerate()
            .find(|(_, worker)| {
                worker
                    .claimed
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
            });
        let (previous, previous_caches) = with_executor_local::<E, _>(|tls| {
            if let Some((index, _)) = worker {
                tls.ready_cursor.set(index);
                tls.allocation_cursor.set(index);
            }
            let previous = tls
                .worker
                .replace(worker.map_or(null(), |(_, worker)| worker));
            let mut caches = tls.caches.borrow_mut();
            let previous_caches = caches
                .iter()
                .any(|cache| !cache.owner.is_null())
                .then(|| replace(&mut *caches, [const { SlabCache::new() }; 1]));
            (previous, previous_caches)
        });
        let worker_guard = WorkerGuard::<E> {
            worker: worker.map(|(_, worker)| worker),
            previous,
            previous_caches,
            _platform: PhantomData,
        };
        let domains = &self.runtime().domains;
        let mut cached: Option<Arc<ExecutorDomain<E>>> = None;
        let mut selected = domains.select_domain(None);
        let mut searching = if E::PERSISTENT_RUNTIME_WORKERS {
            E::runtime_search::<true>()
        } else {
            false
        };
        loop {
            let mut ran = 0;
            if let Some((domain, reservation, weight)) = selected.take() {
                if cached
                    .as_deref()
                    .is_none_or(|previous| previous.id() != domain.id())
                {
                    cached = domains.get_executor_domain(domain.id());
                }
                let budget = if reservation == 0 { usize::MAX } else { 61 };
                let (polls, elapsed) = self.run_domain_batch(&domain, budget, &mut searching);
                ran = polls;
                if reservation != 0 {
                    let charged = elapsed.saturating_mul(1024) / weight;
                    let _ = domain.service.try_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |service| Some(service.saturating_sub(reservation).saturating_add(charged)),
                    );
                }
                drop(domain);
            }
            task_table.drain_retired();
            drain_retired_block_on_states::<E>();
            domains.drain_retired();
            if cached
                .as_deref()
                .is_some_and(|domain| domain.state() != ExecutorDomainState::Active)
            {
                cached = None;
            }
            if ran != 0 && self.has_runnable_tasks(cached.as_deref()) {
                selected = domains.select_domain(cached.as_deref());
                if selected.is_some() {
                    continue;
                }
            }
            if E::PERSISTENT_RUNTIME_WORKERS
                && E::wait_for_runtime_work(|| {
                    self.has_runnable_tasks(cached.as_deref())
                        || task_table.has_retired()
                        || domains.has_retired()
                        || has_retired_block_on_states::<E>()
                })
            {
                searching = E::runtime_search::<true>();
                selected = domains.select_domain(cached.as_deref());
                continue;
            }
            if searching {
                E::runtime_search::<false>();
            }
            break;
        }
        task_table.drain_retired();
        drain_retired_block_on_states::<E>();
        drop(worker_guard);
        self.exit_pump();
        fence(Ordering::SeqCst);
        if self.has_runnable_tasks(cached.as_deref()) {
            self.try_schedule::<false>();
        } else if task_table.has_retired()
            || domains.has_retired()
            || has_retired_block_on_states::<E>()
        {
            self.try_schedule::<true>();
        }
    }

    fn run_domain_batch(
        &self,
        domain: &ExecutorDomain<E>,
        budget: usize,
        searching: &mut bool,
    ) -> (usize, u64) {
        if domain.state() != ExecutorDomainState::Active {
            return (0, 0);
        }
        let start =
            with_executor_local::<E, _>(|tls| tls.ready_cursor.get() % domain.batches.len());
        let owned = (0..domain.batches.len()).find_map(|offset| {
            let slot = &domain.batches[(start + offset) % domain.batches.len()];
            slot.state
                .compare_exchange(
                    BATCH_EMPTY,
                    BATCH_OWNED,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                )
                .is_ok()
                .then_some(slot)
        });
        let Some(owned) = owned else {
            return (0, 0);
        };
        let (previous_batch, previous_domain) = with_executor_local::<E, _>(|tls| {
            (tls.batch.replace(owned), tls.active_domain.replace(domain))
        });
        let _batch = ExecutorBatchGuard::<E> {
            previous_batch,
            previous_domain,
        };
        let table = get_task_table::<E>();
        unsafe {
            let batch = &mut *owned.batch.get();
            batch.elapsed_ns = 0;
            batch.start_poll_sample::<E>();
        }
        let mut ran = 0;
        let mut empty_searches = 0;
        let mut lifo_chain = false;
        while ran < budget {
            let continued_lifo = unsafe { lifo_chain && (*owned.batch.get()).local_task.is_some() };
            if !continued_lifo {
                let batch = unsafe { &mut *owned.batch.get() };
                batch.local_runs = 0;
                batch.tick = batch.tick.wrapping_add(1);
                if batch.tick % DEFAULT_GLOBAL_INTERVAL == 0 {
                    batch.finish_poll_sample::<E>();
                    batch.start_poll_sample::<E>();
                }
            }
            let batch = unsafe { &mut *owned.batch.get() };
            let mut selected = if continued_lifo {
                batch.local_runs += 1;
                batch.local_task.take()
            } else if let Some(task) = batch.local_chain {
                let slot = unsafe { task.slot() };
                batch.local_chain = slot.ready_next.load(Ordering::Relaxed);
                slot.ready_next.store(None, Ordering::Relaxed);
                Some(task)
            } else {
                let injected = if batch.tick % batch.global_interval == 0 {
                    let next =
                        ((GLOBAL_POLL_BUDGET_NS / batch.poll_time_ns.max(1)) as u32).clamp(2, 127);
                    if u32::abs_diff(batch.global_interval, next) > 2 {
                        batch.global_interval = next;
                    }
                    self.take_injected(domain, &owned.spawned, &mut batch.local_chain, 1)
                } else {
                    None
                };
                injected.or_else(|| {
                    if batch.local_task.is_some() {
                        batch.local_task.take()
                    } else {
                        unsafe { owned.spawned.pop() }
                    }
                })
            };
            if selected.is_none() {
                let cap = owned.spawned.remaining_slots().min(128);
                let count = cap.max(1);
                selected = self.take_injected(domain, &owned.spawned, &mut batch.local_chain, count);
            }
            let mut peer_active = false;
            if selected.is_none() {
                batch.finish_poll_sample::<E>();
                *searching = E::PERSISTENT_RUNTIME_WORKERS && E::runtime_search::<true>();
                if !E::PERSISTENT_RUNTIME_WORKERS || *searching {
                    let mut one = (batch.random >> 32) as u32;
                    let two = batch.random as u32;
                    one ^= one << 17;
                    one = one ^ two ^ (one >> 7) ^ (two >> 16);
                    batch.random = (u64::from(two) << 32) | u64::from(one);
                    let victim_start = ((u64::from(two.wrapping_add(one))
                        * domain.batches.len() as u64)
                        >> 32) as usize;
                    selected = (0..domain.batches.len()).find_map(|offset| {
                        let victim =
                            &domain.batches[(victim_start + offset) % domain.batches.len()];
                        if eq(owned, victim) {
                            return None;
                        }
                        peer_active |= victim.state.load(Ordering::Relaxed) == BATCH_OWNED;
                        unsafe { victim.spawned.steal::<false>(Some(&owned.spawned)) }
                    });
                    if selected.is_none() {
                        selected = self.take_injected(domain, &owned.spawned, &mut batch.local_chain, 1);
                    }
                }
            }
            let Some(task) = selected else {
                if E::PERSISTENT_RUNTIME_WORKERS && peer_active && empty_searches < 32 {
                    empty_searches += 1;
                    spin_loop();
                    continue;
                }
                break;
            };
            empty_searches = 0;
            if batch.poll_started.is_none() {
                batch.start_poll_sample::<E>();
            }
            if !continued_lifo {
                batch.poll_count += 1;
            }
            if E::PERSISTENT_RUNTIME_WORKERS && *searching {
                let last = E::runtime_search::<false>();
                *searching = false;
                if last && self.has_runnable_tasks(Some(domain)) {
                    self.try_schedule::<false>();
                }
            }
            poll_slab_task::<E>(table, task);
            ran += 1;
            if with_executor_local::<E, _>(|tls| tls.batch.get() != from_ref(owned)) {
                return (ran, 0);
            }
            lifo_chain = true;
            if ran % 61 == 0 {
                table.drain_retired();
                drain_retired_block_on_states::<E>();
                self.runtime().domains.drain_retired();
                if domain.state() != ExecutorDomainState::Active
                    || self.runtime().domains.has_competition(domain.id())
                {
                    let poll_time_ns = unsafe { (*owned.batch.get()).poll_time_ns };
                    domain
                        .poll_time_ns
                        .store(poll_time_ns.max(1), Ordering::Relaxed);
                    break;
                }
            }
        }
        let batch = unsafe { &mut *owned.batch.get() };
        batch.finish_poll_sample::<E>();
        if budget != usize::MAX {
            domain
                .poll_time_ns
                .store(batch.poll_time_ns.max(1), Ordering::Relaxed);
        }
        (ran, batch.elapsed_ns)
    }
}

#[inline(never)]
pub extern "C" fn pump_trampoline<E: ExecutorPlatform>(_ctx: usize) {
    GlobalAsyncExecutor::<E>::global().pump();
}
