use alloc::alloc::alloc;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::task::Wake;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::cell::UnsafeCell;
use core::fmt::{self, Debug, Formatter};
use core::future::Future;
use core::hint::{cold_path, spin_loop};
use core::marker::PhantomData;
use core::mem::{ManuallyDrop, MaybeUninit, align_of, replace, size_of};
use core::pin::Pin;
use core::ptr::{NonNull, addr_of_mut, drop_in_place, eq, from_ref, with_exposed_provenance_mut};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use crate::cancellation::TaskCancellationGuard;
use crate::domain::{DEFAULT_GLOBAL_INTERVAL, DomainBorrow, GLOBAL_POLL_BUDGET_NS};
use crate::future_allocation::{FutureAllocation, FutureBlock, FutureStorage};
use crate::growable_slab::{SlabBatch, SlabHandle};
use crate::global_async::{
    ExecutorDomain, ExecutorDomainId, ExecutorDomainState, GlobalAsyncExecutor, SpawnLocal, SpawnShared,
};
use crate::platform::{
    CallerActivation, ExecutorPlatform, ExecutorSuspendGuard, ExecutorThreadLocal,
    PollContext, PollContextGuard, current_executor_context, with_executor_local,
};
use crate::sync::Mutex;
use crate::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use crate::thread_state::BlockOnThreadState;
use crossbeam_queue::ArrayQueue;
use kernel_sync::completion::{CompletionPermit, TaskCompletion, TaskToken};
#[cfg(any(loom, feature = "loom"))]
use kernel_sync::AtomicTryUpdate;
use super::slab::ptr::{PTR_GEN_SHIFT, decode_slab_task_ptr, enqueue_slab_task};
use super::slab::queued::QueuedTask;
use super::slab::slot::{PollResult, RESULT_ABANDONED, RESULT_CLAIMED, TaskSlot};
use super::slab::task_slab::{SlotHandle, TaskTable, get_task_table};
use super::task::{STATE_POLLING, STATE_QUEUED};
#[cfg(any(loom, feature = "loom"))]
use loom::lazy_static;
#[cfg(any(loom, feature = "loom"))]
use loom::future::AtomicWaker;
#[cfg(not(any(loom, feature = "loom")))]
use futures_core::task::__internal::AtomicWaker;

pub use kernel_sync::completion::TaskOutcome;
pub use super::blocking::{BlockingJoin, spawn_blocking, spawn_blocking_many};

pub fn yield_now<E: ExecutorPlatform>() {
    let _suspend = ExecutorSuspendGuard::<E>::enter();
    E::yield_now();
}

pub extern "C" fn try_steal_blocking_one<E: ExecutorPlatform>() -> bool {
    let _suspend = ExecutorSuspendGuard::<E>::enter();
    E::try_steal_blocking_one()
}

struct BlockOnWakeState {
    ready: AtomicBool,
    thread_state: Option<Arc<BlockOnThreadState>>,
    refs: AtomicUsize,
    retired_next: AtomicUsize,
}

unsafe fn release_block_on_wake_state<E: ExecutorPlatform, const NOTIFY: bool>(
    ptr: *mut BlockOnWakeState,
) {
    let state = unsafe { &*ptr };
    if state.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    let retired = ptr.expose_provenance();
    let mut head = GlobalAsyncExecutor::<E>::global()
        .retired_block_on_states
        .load(Ordering::Relaxed);
    loop {
        state.retired_next.store(head, Ordering::Relaxed);
        match GlobalAsyncExecutor::<E>::global().retired_block_on_states.compare_exchange(
            head,
            retired,
            Ordering::Release,
            Ordering::Relaxed,
        ) {
            Ok(_) => {
                if NOTIFY && head == 0 {
                    GlobalAsyncExecutor::<E>::global().try_schedule::<true>();
                }
                return;
            }
            Err(actual) => head = actual,
        }
    }
}

pub(crate) fn has_retired_block_on_states<E: ExecutorPlatform>() -> bool {
    GlobalAsyncExecutor::<E>::global()
        .retired_block_on_states
        .load(Ordering::Acquire)
        != 0
}

#[cfg_attr(irq_check, irq::forbidden)]
pub(crate) fn drain_retired_block_on_states<E: ExecutorPlatform>() {
    drain_retired_join_wakers();
    if !has_retired_block_on_states::<E>() {
        return;
    }
    cold_path();
    let mut retired = GlobalAsyncExecutor::<E>::global()
        .retired_block_on_states
        .swap(0, Ordering::Acquire);
    while retired != 0 {
        let state = unsafe {
            Box::from_raw(with_exposed_provenance_mut::<BlockOnWakeState>(
                retired,
            ))
        };
        retired = state.retired_next.load(Ordering::Relaxed);
        drop(state);
    }
}

#[cfg_attr(irq_check, irq::context)]
unsafe fn block_on_waker_clone<E: ExecutorPlatform>(ptr: *const ()) -> RawWaker {
    let state = unsafe { &*ptr.cast::<BlockOnWakeState>() };
    let mut refs = state.refs.load(Ordering::Relaxed);
    loop {
        assert!(
            refs < isize::MAX as usize,
            "block_on waker reference count overflow"
        );
        match state
            .refs
            .compare_exchange(refs, refs + 1, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => return RawWaker::new(ptr, &GlobalAsyncExecutor::<E>::BLOCK_ON_WAKER_VTABLE),
            Err(actual) => refs = actual,
        }
    }
}

#[cfg_attr(irq_check, irq::context)]
unsafe fn block_on_waker_wake<E: ExecutorPlatform>(ptr: *const ()) {
    let ptr = ptr.cast::<BlockOnWakeState>().cast_mut();
    let state = unsafe { &*ptr };
    if let Some(thread_state) = &state.thread_state {
        thread_state.mark_ready();
    } else {
        state.ready.store(true, Ordering::Release);
    }
    unsafe { release_block_on_wake_state::<E, true>(ptr) };
}

#[cfg_attr(irq_check, irq::context)]
unsafe fn block_on_waker_wake_by_ref<E: ExecutorPlatform>(ptr: *const ()) {
    let state = unsafe { &*ptr.cast::<BlockOnWakeState>() };
    if let Some(thread_state) = &state.thread_state {
        thread_state.mark_ready();
    } else {
        state.ready.store(true, Ordering::Release);
    }
}

#[cfg_attr(irq_check, irq::context)]
unsafe fn block_on_waker_drop<E: ExecutorPlatform>(ptr: *const ()) {
    unsafe { release_block_on_wake_state::<E, true>(ptr.cast::<BlockOnWakeState>().cast_mut()) };
}

impl<E: ExecutorPlatform> GlobalAsyncExecutor<E> {
    const BLOCK_ON_WAKER_VTABLE: RawWakerVTable = RawWakerVTable::new(
        block_on_waker_clone::<E>,
        block_on_waker_wake::<E>,
        block_on_waker_wake_by_ref::<E>,
        block_on_waker_drop::<E>,
    );
}

#[cfg_attr(irq_check, irq::forbidden)]
pub fn block_on_waker<E: ExecutorPlatform>(thread_state: Option<Arc<BlockOnThreadState>>) -> Waker {
    let ptr = Box::into_raw(Box::new(BlockOnWakeState {
        ready: AtomicBool::new(false),
        thread_state,
        refs: AtomicUsize::new(1),
        retired_next: AtomicUsize::new(0),
    }));
    let raw = RawWaker::new(ptr.cast(), &GlobalAsyncExecutor::<E>::BLOCK_ON_WAKER_VTABLE);
    unsafe { Waker::from_raw(raw) }
}

pub fn block_on<E: ExecutorPlatform, F>(future: F) -> F::Output
where
    F: Future,
{
    let _suspend = ExecutorSuspendGuard::<E>::enter();
    let waker = block_on_waker::<E>(None);
    let ptr = waker.data().cast::<BlockOnWakeState>().cast_mut();
    let state = unsafe { &*ptr };
    let output = crate::thread_state::drive_future(future, &waker, || {
        drain_retired_block_on_states::<E>();
        if !state.ready.swap(false, Ordering::AcqRel) && !try_steal_blocking_one::<E>() {
            yield_now::<E>();
        }
    });
    let _waker = ManuallyDrop::new(waker);
    unsafe { release_block_on_wake_state::<E, false>(ptr) };
    drain_retired_block_on_states::<E>();
    output
}

pub(crate) struct JoinStorage<T> {
    output: UnsafeCell<MaybeUninit<TaskOutcome<T>>>,
}

impl<T> JoinStorage<T> {
    pub(crate) unsafe fn write(&self, output: TaskOutcome<T>) {
        unsafe {
            (*self.output.get()).write(output);
        }
    }

    unsafe fn take(&self) -> TaskOutcome<T> {
        unsafe { (*self.output.get()).assume_init_read() }
    }

    unsafe fn drop_output(&self) {
        unsafe {
            (*self.output.get()).assume_init_drop();
        }
    }
}

unsafe impl<T: Send> Send for JoinStorage<T> {}
unsafe impl<T: Send> Sync for JoinStorage<T> {}

#[inline(always)]
fn reserve_future<E: ExecutorPlatform, F>(
    slab: &'static TaskTable<E>,
    local: &ExecutorThreadLocal<E>,
    future: F,
    refs: u32,
    layout: Layout,
) -> (FutureAllocation, SlotHandle, &'static TaskSlot) {
    let allocation = FutureAllocation::allocate(layout.size(), layout.align())
        .expect("future heap allocation failed");
    let (slot_handle, slot) = match slab.allocate_with_refs::<true>(refs, Some(local)) {
        Some(reserved) => reserved,
        None => unsafe {
            allocation.release();
            panic!("task table allocation failed");
        },
    };
    unsafe { allocation.ptr.as_ptr().cast::<F>().write(future) };
    (allocation, slot_handle, slot)
}

pub struct OwnedJoinHandle<T: Send + 'static, E: ExecutorPlatform> {
    shard_idx: u8,
    local_idx: u32,
    generation: u32,
    consumed: bool,
    slot: Option<&'static TaskSlot>,
    storage: *mut JoinStorage<T>,
    _marker: PhantomData<fn() -> E>,
}

unsafe impl<T: Send + 'static, E: ExecutorPlatform> Send for OwnedJoinHandle<T, E> {}

impl<T: Send + 'static, E: ExecutorPlatform> Future for OwnedJoinHandle<T, E> {
    type Output = TaskOutcome<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = unsafe { self.get_unchecked_mut() };

        if this.consumed {
            panic!("JoinHandle polled after completion");
        }
        let Some(slot) = this.slot else {
            this.consumed = true;
            return Poll::Ready(TaskOutcome::Cancelled);
        };

        if !slot.is_completed() {
            slot.update_join_waker(cx.waker());
            if !slot.is_completed() {
                return Poll::Pending;
            }
        }
        let result = unsafe { (&*this.storage).take() };
        unsafe {
            get_task_table::<E>().decrement_owned_refs(
                slot,
                this.shard_idx as usize,
                this.local_idx as usize,
                this.generation,
                1,
            );
        }
        this.consumed = true;
        Poll::Ready(result)
    }
}

impl<T: Send + 'static, E: ExecutorPlatform> Drop for OwnedJoinHandle<T, E> {
    fn drop(&mut self) {
        if !self.consumed && let Some(slot) = self.slot {
            let slab = get_task_table::<E>();
            loop {
                let ptr = slot.result_ptr.load(Ordering::Acquire);
                if ptr == RESULT_ABANDONED {
                    break;
                }
                if ptr == RESULT_CLAIMED {
                    while !slot.is_completed() {
                        spin_loop();
                    }
                    unsafe { (&*self.storage).drop_output() };
                    break;
                }
                if slot
                    .result_ptr
                    .compare_exchange(
                        ptr,
                        RESULT_ABANDONED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    break;
                }
            }
            unsafe {
                slab.decrement_owned_refs(
                    slot,
                    self.shard_idx as usize,
                    self.local_idx as usize,
                    self.generation,
                    1,
                );
            }
        }
    }
}

pub fn spawn<E: ExecutorPlatform, F, T>(future: F) -> OwnedJoinHandle<T, E>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    spawn_in_executor_domain::<E, _, _>(
        E::default_domain(),
        future,
    )
}

pub fn spawn_in_executor_domain<E: ExecutorPlatform, F, T>(
    domain: &ExecutorDomain<E>,
    future: F,
) -> OwnedJoinHandle<T, E>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    assert!(
        !E::in_interrupt_context(),
        "attempted to spawn a task from interrupt context"
    );
    let executor = GlobalAsyncExecutor::<E>::global();
    let handle = with_executor_local::<E, _>(|local| {
        if domain.state() != ExecutorDomainState::Active {
            return Err(SpawnToPortError::DomainClosing);
        }
        let slab = executor.task_table.get().expect("task table not initialized");
        let layout = Layout::from_size_align(
            size_of::<F>().max(size_of::<JoinStorage<T>>()),
            align_of::<F>().max(align_of::<JoinStorage<T>>()),
        ).expect("owned task layout overflow");
        let (allocation, slot_handle, slot) =
            reserve_future::<E, _>(slab, local, future, 3, layout.pad_to_align());
        let storage = allocation.ptr.as_ptr().cast::<JoinStorage<T>>();
        let (shard_idx, local_idx, generation) = slot_handle.indices();
        unsafe { slot.init_joinable::<F, T>(domain.id(), allocation, storage) };
        executor.enqueue_task::<SpawnLocal>(
            domain, local, slot,
        );
        Ok(OwnedJoinHandle {
            shard_idx: shard_idx as u8,
            local_idx: local_idx as u32,
            generation,
            consumed: false,
            slot: Some(slot),
            storage,
            _marker: PhantomData,
        })
    }).unwrap_or_else(|_| OwnedJoinHandle {
        shard_idx: 0,
        local_idx: 0,
        generation: 0,
        consumed: false,
        slot: None,
        storage: core::ptr::null_mut(),
        _marker: PhantomData,
    });
    handle
}

pub fn spawn_detached<E: ExecutorPlatform, F>(future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_detached_in_executor_domain::<E, _>(
        E::default_domain(),
        future,
    );
}

pub fn spawn_detached_in_executor_domain<E: ExecutorPlatform, F>(
    domain: &ExecutorDomain<E>,
    future: F,
) where
    F: Future<Output = ()> + Send + 'static,
{
    assert!(
        !E::in_interrupt_context(),
        "attempted to spawn a task from interrupt context"
    );
    let executor = GlobalAsyncExecutor::<E>::global();
    with_executor_local::<E, _>(|local| {
        if domain.state() != ExecutorDomainState::Active {
            return;
        }
        let domain_id = domain.id();
        let slab = executor.task_table.get().expect("task table not initialized");
        let (allocation, _, slot) =
            reserve_future::<E, _>(slab, local, future, 2, Layout::new::<F>());
        unsafe { slot.init_detached::<F>(Some(domain_id), allocation) };

        executor.enqueue_task::<SpawnShared>(domain, local, slot);
    });
}

enum FutureSlot<F: Future> {
    Running(F),
    Done(Option<F::Output>),
}

struct JoinAllReady {
    ready: ArrayQueue<usize>,
    waker: AtomicWaker,
    closed: AtomicBool,
}

struct JoinAllWaker {
    index: usize,
    state: Arc<JoinAllReady>,
    queued: AtomicBool,
}

struct RetiredJoinWakers {
    pending: AtomicBool,
    entries: Mutex<VecDeque<Arc<JoinAllWaker>>>,
}

#[cfg(not(any(loom, feature = "loom")))]
static RETIRED_JOIN_WAKERS: RetiredJoinWakers = RetiredJoinWakers {
    pending: AtomicBool::new(false),
    entries: Mutex::new(VecDeque::new()),
};

#[cfg(any(loom, feature = "loom"))]
lazy_static! {
    static ref RETIRED_JOIN_WAKERS: RetiredJoinWakers = RetiredJoinWakers {
        pending: AtomicBool::new(false),
        entries: Mutex::new(VecDeque::new()),
    };
}

#[cfg_attr(irq_check, irq::forbidden)]
fn drain_retired_join_wakers() {
    if !RETIRED_JOIN_WAKERS.pending.load(Ordering::Acquire) {
        return;
    }

    let released = {
        let mut entries = RETIRED_JOIN_WAKERS.entries.lock();
        let mut released = Vec::new();
        let budget = entries.len().min(128);
        for _ in 0..budget {
            let waker = entries.pop_front().expect("retired join waker missing");
            if Arc::strong_count(&waker) == 1 {
                released.push(waker);
            } else {
                entries.push_back(waker);
            }
        }
        RETIRED_JOIN_WAKERS
            .pending
            .store(!entries.is_empty(), Ordering::Release);
        released
    };
    drop(released);
}

impl Wake for JoinAllWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if self.state.closed.load(Ordering::Acquire)
            || self.queued.swap(true, Ordering::AcqRel)
        {
            return;
        }

        self.state
            .ready
            .push(self.index)
            .expect("join ready queue full");
        self.state.waker.wake();
    }
}

pub struct JoinAll<F: Future> {
    slots: Vec<FutureSlot<F>>,
    wakers: Vec<Arc<JoinAllWaker>>,
    state: Arc<JoinAllReady>,
    remaining: usize,
}

impl<F: Future> JoinAll<F> {
    pub fn new(fs: Vec<F>) -> Self {
        drain_retired_join_wakers();
        let remaining = fs.len();
        let slots = fs.into_iter().map(FutureSlot::Running).collect();
        let state = Arc::new(JoinAllReady {
            ready: ArrayQueue::new(remaining.max(1)),
            waker: AtomicWaker::new(),
            closed: AtomicBool::new(false),
        });
        let wakers = (0..remaining)
            .map(|index| {
                state.ready.push(index).expect("join ready queue full");
                Arc::new(JoinAllWaker {
                    index,
                    state: state.clone(),
                    queued: AtomicBool::new(true),
                })
            })
            .collect();

        Self {
            slots,
            wakers,
            state,
            remaining,
        }
    }
}

impl<F: Future> Drop for JoinAll<F> {
    #[cfg_attr(irq_check, irq::forbidden)]
    fn drop(&mut self) {
        self.state.closed.store(true, Ordering::Release);
        #[cfg(not(any(loom, feature = "loom")))]
        self.state.waker.take();
        #[cfg(any(loom, feature = "loom"))]
        self.state.waker.take_waker();

        self.slots.clear();
        let mut outstanding = Vec::new();
        for waker in self.wakers.drain(..) {
            if Arc::strong_count(&waker) != 1 {
                outstanding.push(waker);
            }
        }
        if !outstanding.is_empty() {
            let mut entries = RETIRED_JOIN_WAKERS.entries.lock();
            entries.extend(outstanding);
            RETIRED_JOIN_WAKERS.pending.store(true, Ordering::Release);
        }
        drain_retired_join_wakers();
    }
}

impl<F: Future> Future for JoinAll<F> {
    type Output = Vec<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = unsafe { self.get_unchecked_mut() };

        if this.remaining == 0 {
            return Poll::Ready(join_all_take_output(&mut this.slots));
        }

        #[cfg(not(any(loom, feature = "loom")))]
        this.state.waker.register(cx.waker());
        #[cfg(any(loom, feature = "loom"))]
        this.state.waker.register_by_ref(cx.waker());

        let budget = this.state.ready.len().min(128);
        for _ in 0..budget {
            let Some(i) = this.state.ready.pop() else {
                break;
            };
            let slot = &mut this.slots[i];

            if let FutureSlot::Running(fut) = slot {
                let child = &this.wakers[i];
                child.queued.swap(false, Ordering::AcqRel);
                let waker = Waker::from(child.clone());
                let mut child_cx = Context::from_waker(&waker);
                let pinned = unsafe { Pin::new_unchecked(fut) };

                if let Poll::Ready(result) = pinned.poll(&mut child_cx) {
                    child.queued.store(true, Ordering::Release);
                    *slot = FutureSlot::Done(Some(result));
                    this.remaining -= 1;

                    if this.remaining == 0 {
                        return Poll::Ready(join_all_take_output(&mut this.slots));
                    }
                }
            }
        }

        if !this.state.ready.is_empty() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

fn join_all_take_output<F: Future>(slots: &mut [FutureSlot<F>]) -> Vec<F::Output> {
    let mut out = Vec::with_capacity(slots.len());

    for slot in slots.iter_mut() {
        match slot {
            FutureSlot::Done(result) => {
                out.push(result.take().expect("result already taken"));
            }
            FutureSlot::Running(_) => {
                panic!("JoinAll completed with running child");
            }
        }
    }

    out
}

const PORT_COMPLETING: usize = 1;

#[derive(Debug, PartialEq, Eq)]
pub enum PortCancelError {
    NotFound,
    AlreadyComplete,
}

pub const MAX_PORT_TASK_KEY: u64 = (1 << 62) - 1;
const PORT_CLOSED: usize = 1 << (usize::BITS - 1);

#[derive(Debug, Default)]
pub struct PortTaskGroup {
    state: AtomicUsize,
}

impl PortTaskGroup {
    pub fn is_closed(&self) -> bool {
        self.state.load(Ordering::Acquire) & PORT_CLOSED != 0
    }

    pub fn outstanding(&self) -> usize {
        self.state.load(Ordering::Acquire) & !PORT_CLOSED
    }

    pub(crate) fn publish(&self, slot: &TaskSlot) -> bool {
        slot.port_owner.store(from_ref(self).addr(), Ordering::Release);
        self.state.fetch_add(1, Ordering::AcqRel) & PORT_CLOSED == 0
    }

    pub(crate) fn retire(&self, slot: &TaskSlot) {
        slot.port_owner.store(0, Ordering::Release);
        self.state.fetch_sub(1, Ordering::Release);
    }

    pub fn cancel<E: ExecutorPlatform>(&self, key: u64) -> Result<(), PortCancelError> {
        if key == 0 || key > MAX_PORT_TASK_KEY {
            return Err(PortCancelError::NotFound);
        }
        let Some((shard, local, _)) = decode_slab_task_ptr(key as usize + 1) else {
            return Err(PortCancelError::NotFound);
        };
        let table = get_task_table::<E>();
        let Some((handle, slot)) = table.slab.lookup(shard as u8, local as u32, None) else {
            return Err(PortCancelError::NotFound);
        };
        self.abort(table, handle, slot, Some(key))
    }

    fn abort<E: ExecutorPlatform>(
        &self,
        table: &TaskTable<E>,
        handle: SlabHandle,
        slot: &TaskSlot,
        key: Option<u64>,
    ) -> Result<(), PortCancelError> {
        let owner = from_ref(self).addr();
        if slot.port_owner.load(Ordering::Acquire) & !PORT_COMPLETING != owner
            || !table.increment_slot_ref(slot, handle.generation)
        {
            return Err(PortCancelError::NotFound);
        }
        let (shard, local, generation) = SlotHandle { handle }.indices();
        let current = slot.port_owner.load(Ordering::Acquire);
        let result = if key.is_some_and(|id| slot.port_key.load(Ordering::Relaxed) != id) {
            Err(PortCancelError::NotFound)
        } else if current == (owner | PORT_COMPLETING) {
            Err(PortCancelError::AlreadyComplete)
        } else if current == owner && slot.request_abort() {
            enqueue_slab_task::<E>(shard, local, generation);
            Ok(())
        } else {
            Err(PortCancelError::NotFound)
        };
        table.decrement_ref::<false>(shard, local, generation);
        result
    }

    pub fn close<E: ExecutorPlatform>(&self) {
        let previous = self.state.fetch_or(PORT_CLOSED, Ordering::AcqRel);
        if previous == 0 || previous & PORT_CLOSED != 0 {
            return;
        }
        let table = get_task_table::<E>();
        let mut remaining = usize::MAX;
        table.slab.scan_slots(&mut [0; 3], &mut remaining, |handle, slot| {
            let _ = self.abort(table, handle, slot, None);
        });
    }
}

impl TaskSlot {
    pub(crate) fn port_keys_exhausted(&self) -> bool {
        self.port_key.load(Ordering::Relaxed) >> PTR_GEN_SHIFT == (MAX_PORT_TASK_KEY >> PTR_GEN_SHIFT)
    }

    fn next_port_key(&self, token: TaskToken) -> u64 {
        let index_mask = (1u64 << PTR_GEN_SHIFT) - 1;
        let index = (token.raw() as u64 - 1) & index_mask;
        let previous = self.port_key.load(Ordering::Relaxed);
        let key = ((previous & !index_mask) + (1 << PTR_GEN_SHIFT)) | index;
        debug_assert!(key <= MAX_PORT_TASK_KEY);
        self.port_key.store(key, Ordering::Relaxed);
        key
    }
}

struct PortFuture<F, P: CompletionPermit<T>, T> {
    future: F,
    terminal: PortTerminal<P, T>,
}

struct PortTerminal<P: CompletionPermit<T>, T> {
    group: Arc<PortTaskGroup>,
    slot: &'static TaskSlot,
    permit: Option<P>,
    completion: TaskCompletion<T>,
}

impl<F, P, T> PortFuture<F, P, T>
where
    F: Future + Send + 'static,
    F::Output: Into<T>,
    P: CompletionPermit<T>,
    T: Send + 'static,
{
    #[inline(always)]
    unsafe fn attach(
        allocation: FutureAllocation,
        slot: &'static TaskSlot,
        domain: Option<ExecutorDomainId>,
        group: &Arc<PortTaskGroup>,
        task: TaskToken,
        key: u64,
        permit: P,
    ) {
        let ptr = allocation.ptr.as_ptr().cast::<Self>();
        unsafe {
            addr_of_mut!((*ptr).terminal).write(PortTerminal {
                group: group.clone(),
                slot,
                permit: Some(permit),
                completion: TaskCompletion { task, key, outcome: TaskOutcome::Cancelled },
            });
            slot.init_detached::<Self>(domain, allocation);
        }
    }
}

impl<F, P, T> Future for PortFuture<F, P, T>
where
    F: Future,
    F::Output: Into<T>,
    P: CompletionPermit<T>,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = unsafe { self.get_unchecked_mut() };
        unsafe { Pin::new_unchecked(&mut this.future) }.poll(cx).map(|output| {
            this.terminal.completion.outcome = TaskOutcome::Completed(output.into());
        })
    }
}

impl<P: CompletionPermit<T>, T> Drop for PortTerminal<P, T> {
    fn drop(&mut self) {
        self.slot.port_owner.store(Arc::as_ptr(&self.group).addr() | PORT_COMPLETING, Ordering::Release);
        let outcome = replace(&mut self.completion.outcome, TaskOutcome::Cancelled);
        self.permit.take().expect("completion permit missing").complete(TaskCompletion {
            task: self.completion.task,
            key: self.completion.key,
            outcome,
        });
        self.group.retire(self.slot);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnToPortError {
    InvalidDomain,
    DomainClosing,
    InterruptContext,
    FutureAllocationFailed,
    TaskAllocationFailed,
}

pub enum FirstPoll<'a, E: ExecutorPlatform> {
    Caller(&'a mut CallerFrame<E>),
    Shared,
    Local,
}

struct CallerPoll<'a, E: ExecutorPlatform, F> {
    group: &'a PortTaskGroup,
    slab: &'static TaskTable<E>,
    frame: &'a mut Option<(SlabHandle, FutureAllocation, &'static TaskSlot)>,
    future: Option<*mut F>,
}

impl<E: ExecutorPlatform, F> Drop for CallerPoll<'_, E, F> {
    #[inline(always)]
    fn drop(&mut self) {
        if let Some(ptr) = self.future.take() {
            unsafe { drop_in_place(ptr) };
        }
        self.finish();
    }
}

impl<E: ExecutorPlatform, F> CallerPoll<'_, E, F> {
    #[inline(always)]
    fn finish(&mut self) {
        if let Some((handle, _, slot)) = *self.frame {
            let exhausted = slot.port_keys_exhausted();
            unsafe { self.slab.finish_caller(SlotHandle { handle }, slot, self.frame, self.group) };
            if exhausted && let Some((_, allocation, _)) = self.frame.take() {
                unsafe { allocation.release() };
            }
        }
    }
}

pub struct CallerFrame<E: ExecutorPlatform> {
    permit: Option<DomainBorrow<'static, E>>,
    storage: Option<(SlabHandle, FutureAllocation, &'static TaskSlot)>,
}

impl<E: ExecutorPlatform> CallerFrame<E> {
    pub fn new() -> Self {
        Self { permit: None, storage: None }
    }
}

impl<E: ExecutorPlatform> Debug for CallerFrame<E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("CallerFrame")
    }
}

unsafe impl<E: ExecutorPlatform> Send for CallerFrame<E> {}

impl<E: ExecutorPlatform> Drop for CallerFrame<E> {
    fn drop(&mut self) {
        if let Some((handle, allocation, _)) = self.storage.take() {
            unsafe {
                allocation.release();
                get_task_table::<E>().slab.release(handle);
            }
        }
    }
}

pub const PORT_BATCH_SIZE: usize = 32;
const FUTURE_BLOCK_BYTES: usize = 20 * 1024;
const MAX_POOLED_FUTURE_SIZE: usize = 2048;

struct FutureBatch {
    block: NonNull<FutureBlock>,
    next: NonNull<u8>,
    layout: Layout,
    unused: usize,
}

impl Drop for FutureBatch {
    fn drop(&mut self) {
        if self.unused != 0 {
            unsafe { FutureBlock::release(self.block, self.unused) };
        }
    }
}

pub struct PortBatch<'a, E: ExecutorPlatform> {
    executor: &'static GlobalAsyncExecutor<E>,
    local: &'a ExecutorThreadLocal<E>,
    slab: &'static TaskTable<E>,
    domain: &'a ExecutorDomain<E>,
    group: &'a Arc<PortTaskGroup>,
    slots: Option<SlabBatch<'static, TaskSlot>>,
    futures: Option<FutureBatch>,
    head: Option<QueuedTask>,
    tail: Option<QueuedTask>,
    affinity: Option<usize>,
    len: usize,
}

impl<E: ExecutorPlatform> PortBatch<'_, E> {
    pub fn spawn<F, P, T>(
        &mut self,
        remaining: usize,
        affinity: Option<usize>,
        make_task: impl FnOnce() -> (F, P),
    ) -> Result<u64, SpawnToPortError>
    where
        F: Future + Send + 'static,
        F::Output: Into<T>,
        P: CompletionPermit<T>,
        T: Send + 'static,
    {
        let layout = Layout::new::<PortFuture<F, P, T>>();
        if layout.size() <= MAX_POOLED_FUTURE_SIZE
            && self.futures.as_ref().is_none_or(|batch| batch.unused == 0)
        {
            let header = size_of::<FutureBlock>().next_multiple_of(layout.align());
            let count = remaining
                .min(PORT_BATCH_SIZE - self.len)
                .min((FUTURE_BLOCK_BYTES - header) / layout.size());
            if count > 1 {
                let items = Layout::array::<PortFuture<F, P, T>>(count).unwrap();
                let (whole, offset) = Layout::new::<FutureBlock>().extend(items).unwrap();
                if let Some(ptr) = NonNull::new(unsafe { alloc(whole) }) {
                    let block = ptr.cast::<FutureBlock>();
                    unsafe {
                        block.write(FutureBlock { layout: whole, refs: AtomicUsize::new(count) });
                    }
                    self.futures = Some(FutureBatch {
                        block,
                        next: unsafe { ptr.add(offset) },
                        layout,
                        unused: count,
                    });
                }
            }
        }
        let allocation = if let Some(batch) = &mut self.futures
            && batch.unused != 0
            && batch.layout == layout
        {
            let ptr = batch.next;
            batch.next = unsafe { ptr.add(layout.size()) };
            batch.unused -= 1;
            FutureAllocation { ptr: ptr.cast(), storage: FutureStorage::Shared(batch.block) }
        } else {
            FutureAllocation::allocate(layout.size(), layout.align())
                .ok_or(SpawnToPortError::FutureAllocationFailed)?
        };
        let entry = match self.slots.as_mut().and_then(Iterator::next) {
            Some(entry) => entry,
            None => {
                let limit = remaining.clamp(1, PORT_BATCH_SIZE - self.len);
                let Some(mut slots) = self.slab.slab.reserve_batch(self.local, limit) else {
                    unsafe { allocation.release() };
                    return Err(SpawnToPortError::TaskAllocationFailed);
                };
                let first = slots.next().unwrap();
                self.slots = Some(slots);
                first
            }
        };
        let (handle, slot) = unsafe { self.slab.slab.activate_entry(entry) };
        let mut frame = CallerFrame::<E> { permit: None, storage: Some((handle, allocation, slot)) };
        let (future, permit) = make_task();
        let allocation = frame.storage.take().unwrap().1;
        let (handle, slot) = unsafe { TaskTable::<E>::activate(handle, slot, 2) };
        let token = handle.token();
        let key = slot.next_port_key(token);
        unsafe {
            let ptr = allocation.ptr.as_ptr().cast::<PortFuture<F, P, T>>();
            addr_of_mut!((*ptr).future).write(future);
            PortFuture::<F, P, T>::attach(allocation, slot, Some(self.domain.id()), self.group, token, key, permit);
        }
        slot.port_owner.store(Arc::as_ptr(self.group).addr(), Ordering::Release);
        let task = unsafe { QueuedTask::from_slot(slot) };
        if let Some(previous) = self.tail.replace(task) {
            unsafe { previous.slot() }.ready_next.store(Some(task), Ordering::Relaxed);
            if self.affinity != affinity {
                self.affinity = None;
            }
        } else {
            self.head = Some(task);
            self.affinity = affinity;
        }
        self.len += 1;
        if self.len == PORT_BATCH_SIZE {
            self.flush();
        }
        Ok(key)
    }

    fn flush(&mut self) {
        let Some(first) = self.head.take() else { return };
        let last = self.tail.take().unwrap();
        let count = replace(&mut self.len, 0);
        debug_assert!(unsafe { last.slot() }.ready_next.load(Ordering::Relaxed).is_none());
        if self.group.state.fetch_add(count, Ordering::AcqRel) & PORT_CLOSED != 0 {
            let mut next = Some(first);
            while let Some(task) = next {
                let slot = unsafe { task.slot() };
                slot.request_abort();
                next = slot.ready_next.load(Ordering::Relaxed);
            }
        }
        self.executor.inject_chain(self.domain, first, last, count, self.affinity.is_some());
        let wakes = if E::PERSISTENT_RUNTIME_WORKERS { 1 } else { count.min(self.executor.worker_count()) };
        for _ in 0..wakes {
            self.executor.try_schedule::<false>();
        }
    }
}

impl<E: ExecutorPlatform> Drop for PortBatch<'_, E> {
    fn drop(&mut self) {
        self.flush();
    }
}

pub fn spawn_many_to_port<E: ExecutorPlatform, R>(
    domain: &ExecutorDomain<E>,
    group: &Arc<PortTaskGroup>,
    submit: impl FnOnce(&mut PortBatch<'_, E>) -> R,
) -> Result<R, SpawnToPortError> {
    if E::in_interrupt_context() {
        return Err(SpawnToPortError::InterruptContext);
    }
    let executor = GlobalAsyncExecutor::<E>::global();
    let held = executor.runtime().domains.borrow_executor_domain(domain.id())
        .filter(|held| eq(&**held, domain))
        .ok_or(SpawnToPortError::InvalidDomain)?;
    if held.state() != ExecutorDomainState::Active {
        return Err(SpawnToPortError::DomainClosing);
    }
    with_executor_local::<E, _>(|local| {
        Ok(submit(&mut PortBatch {
            executor,
            local,
            slab: executor.task_table.get().expect("task table not initialized"),
            domain: &held,
            group,
            slots: None,
            futures: None,
            head: None,
            tail: None,
            affinity: None,
            len: 0,
        }))
    })
}

#[inline(always)]
pub fn try_submit_in_executor_domain<E: ExecutorPlatform, F, P, T>(
    domain: &ExecutorDomain<E>,
    first_poll: FirstPoll<'_, E>,
    make_future: impl FnOnce() -> F,
    group: &Arc<PortTaskGroup>,
    make_permit: impl FnOnce() -> P,
) -> Result<(u64, Poll<TaskCompletion<T>>), SpawnToPortError>
where
    F: Future + Send + 'static,
    F::Output: Into<T>,
    P: CompletionPermit<T>,
    T: Send + 'static,
{
    if E::in_interrupt_context() {
        return Err(SpawnToPortError::InterruptContext);
    }
    let executor = GlobalAsyncExecutor::<E>::global();
    E::with_executor_local(#[inline(always)] |local| {
        let domains = &executor.runtime().domains;
        let slab = executor.task_table.get().expect("task table not initialized");
        let mut fresh;
        let (caller, can_inline, prefer_shared) = match first_poll {
            FirstPoll::Caller(frame) => (frame, true, true),
            FirstPoll::Shared | FirstPoll::Local => {
                fresh = CallerFrame::new();
                (&mut fresh, false, matches!(first_poll, FirstPoll::Shared))
            }
        };
        let active = !can_inline && eq(local.active_domain.get(), domain);
        if !active && caller.permit.as_deref().is_none_or(|held| !eq(held, domain)) {
            if can_inline {
                cold_path();
            }
            caller.permit = None;
            let permit = domains.borrow_executor_domain(domain.id())
                .filter(|held| eq(&**held, domain))
                .ok_or(SpawnToPortError::InvalidDomain)?;
            if permit.state() != ExecutorDomainState::Active {
                return Err(SpawnToPortError::DomainClosing);
            }
            caller.permit = Some(permit);
        } else if domain.state() != ExecutorDomainState::Active {
            caller.permit = None;
            return Err(SpawnToPortError::DomainClosing);
        }
        let mut inline = can_inline && local.current.get().is_none();
        let cache = &mut caller.storage;
        let layout = Layout::new::<PortFuture<F, P, T>>();
        let dormant = cache.as_ref().is_some_and(|(_, allocation, _)| {
            matches!(allocation.storage, FutureStorage::Heap(held)
                if held.size() >= layout.size() && held.align() >= layout.align())
        });
        let (handle, slot, storage) = if dormant {
            let (handle, allocation, slot) = cache.as_ref().unwrap();
            (SlotHandle { handle: *handle }, *slot, allocation.ptr)
        } else {
            if can_inline {
                cold_path();
            }
            if let Some((handle, allocation, _)) = cache.take() {
                unsafe {
                    allocation.release();
                    slab.slab.release(handle);
                }
            }
            let Some(allocation) = FutureAllocation::allocate(layout.size(), layout.align()) else {
                caller.permit = None;
                return Err(SpawnToPortError::FutureAllocationFailed);
            };
            let refs = if can_inline { 0 } else { 2 };
            let Some((handle, slot)) = slab.allocate_with_refs::<true>(refs, Some(local)) else {
                unsafe { allocation.release() };
                caller.permit = None;
                return Err(SpawnToPortError::TaskAllocationFailed);
            };
            let storage = allocation.ptr;
            *cache = Some((handle.handle, allocation, slot));
            (handle, slot, storage)
        };
        let mut poll = CallerPoll { group, slab, frame: cache, future: None };
        let token = TaskToken::from_raw(slot.task_id.load(Ordering::Relaxed) as usize).expect("invalid task token");
        let completion_key = slot.next_port_key(token);
        let mut charge = None;
        if inline && caller.permit.as_deref().unwrap().has_queued_work() {
            inline = false;
        } else if inline && domains.has_competition(domain.id()) {
            let mut floor = domains.selection.lock();
            let service = domain.service.load(Ordering::Relaxed).max(*floor);
            let mut minimum = service;
            let mut contended = false;
            let mut backlog = false;
            domains.visit_ready(|other| {
                contended = true;
                backlog = other.id() == domain.id();
                minimum = minimum.min(other.service.load(Ordering::Relaxed).max(*floor));
                !backlog
            });
            if contended {
                let weight = domain.weight() as u64;
                let poll_ns = domain.poll_time_ns.load(Ordering::Relaxed);
                let budget = poll_ns.saturating_mul(u64::from(DEFAULT_GLOBAL_INTERVAL - 1))
                    .min(GLOBAL_POLL_BUDGET_NS) * 1024 / weight;
                if backlog || service - minimum > budget {
                    inline = false;
                } else {
                    *floor = minimum;
                    let reservation = poll_ns.saturating_mul(1024) / weight;
                    domain.service.fetch_max(service, Ordering::Relaxed);
                    domain.service.fetch_add(reservation, Ordering::Relaxed);
                    charge = Some((weight, reservation));
                }
            }
        }

        let ptr = storage.as_ptr().cast::<PortFuture<F, P, T>>();
        let future = unsafe { addr_of_mut!((*ptr).future) };
        unsafe { future.write(make_future()) };
        poll.future = Some(future);
        if !inline {
            if can_inline {
                cold_path();
            }
            let permit = make_permit();
            slot.state.store(STATE_QUEUED, Ordering::Release);
            if can_inline {
                slot.arm_caller(handle.indices().2);
            }
            let allocation = poll.frame.take().unwrap().1;
            poll.future = None;
            unsafe {
                PortFuture::<F, P, T>::attach(allocation, slot, None, group, token, completion_key, permit);
            }
            if !group.publish(slot) {
                slot.request_abort();
            }
            slot.domain_id.store(domain.id().raw(), Ordering::Release);
            if prefer_shared {
                executor.enqueue_task::<SpawnShared>(domain, local, slot);
            } else {
                executor.enqueue_task::<SpawnLocal>(domain, local, slot);
            }
            caller.permit = None;
            return Ok((completion_key, Poll::Pending));
        };

        slot.state.store(STATE_POLLING, Ordering::Release);
        let accepted = !poll.group.is_closed();
        let (shard, index, generation) = handle.indices();
        let waker = unsafe {
            Waker::from_raw(RawWaker::new(
                from_ref(slot).cast(),
                &GlobalAsyncExecutor::<E>::CALLER_WAKER_VTABLE,
            ))
        };
        let activation = CallerActivation {
            domain_id: domain.id().raw(),
            slot,
            group: from_ref(poll.group),
        };
        let guard = PollContextGuard {
            local,
            previous: None,
            previous_wake: local.current_wake.replace(token.raw()),
        };
        local.current.set(Some(PollContext::Caller(activation)));
        let started = charge.map(|_| E::scheduler_time_ns());
        let result = if !accepted {
            cold_path();
            unsafe { drop_in_place(poll.future.take().unwrap()) };
            drop(guard);
            ManuallyDrop::new(poll).finish();
            Poll::Ready(TaskOutcome::Cancelled)
        } else {
            match unsafe { Pin::new_unchecked(&mut *future) }.poll(&mut Context::from_waker(&waker)) {
                Poll::Ready(output) => {
                    unsafe { drop_in_place(poll.future.take().unwrap()) };
                    drop(guard);
                    ManuallyDrop::new(poll).finish();
                    Poll::Ready(TaskOutcome::Completed(output.into()))
                }
                Poll::Pending => {
                    if slot.port_owner.load(Ordering::Relaxed) == 0 {
                        activation.activate(local);
                    }
                    unsafe {
                        let permit = make_permit();
                        poll.future = None;
                        let allocation = poll.frame.take().unwrap().1;
                        PortFuture::<F, P, T>::attach(allocation, slot, None, group, token, completion_key, permit);
                    }
                    slot.domain_id.store(domain.id().raw(), Ordering::Release);
                    let refs = match slot.finish_pending::<E>(domain.id(), token.raw()) {
                        PollResult::Completed => 2,
                        PollResult::Pending => 1,
                        PollResult::Requeued => 0,
                    };
                    drop(guard);
                    if refs != 0 {
                        unsafe { slab.decrement_owned_refs(slot, shard, index, generation, refs) };
                    }
                    caller.permit = None;
                    Poll::Pending
                }
            }
        };
        if let Some((weight, reservation)) = charge {
            let elapsed = E::scheduler_time_ns().saturating_sub(started.unwrap());
            let charged = elapsed.saturating_mul(1024) / weight;
            let _ = domain.service.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(reservation).saturating_add(charged))
            });
        }
        Ok((completion_key, result.map(|outcome| TaskCompletion {
            task: token,
            key: completion_key,
            outcome,
        })))
    })
}

pub fn task_cancellation_guard<E: ExecutorPlatform>() -> TaskCancellationGuard {
    let token = current_executor_context::<E>().map_or(0, |context| context.task_id);
    if let Some((shard, local, generation)) = decode_slab_task_ptr(token) {
        let table = get_task_table::<E>();
        assert!(table.increment_ref(shard, local, generation));
        let slot = table.get_slot(shard, local, generation).expect("cancellation task missing");
        slot.cancellation_guards.fetch_add(1, Ordering::AcqRel);
    }
    TaskCancellationGuard {
        token,
        cancelled: task_cancellation_requested::<E>,
        release: release_task_cancellation_guard::<E>,
    }
}

extern "C" fn task_cancellation_requested<E: ExecutorPlatform>(token: usize) -> bool {
    let Some((shard, local, generation)) = decode_slab_task_ptr(token) else {
        return false;
    };
    get_task_table::<E>().get_slot(shard, local, generation)
        .is_some_and(TaskSlot::cancellation_requested)
}

extern "C" fn release_task_cancellation_guard<E: ExecutorPlatform>(token: usize) {
    let Some((shard, local, generation)) = decode_slab_task_ptr(token) else {
        return;
    };
    let table = get_task_table::<E>();
    let slot = table.get_slot(shard, local, generation).expect("cancellation task missing");
    let previous = slot.cancellation_guards.fetch_sub(1, Ordering::AcqRel);
    assert!(previous != 0);
    if previous == 1 && slot.cancellation_requested() {
        enqueue_slab_task::<E>(shard, local, generation);
    }
    table.decrement_ref::<false>(shard, local, generation);
}
