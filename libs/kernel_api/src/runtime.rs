use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use crate::kernel_types::runtime::Stopwatch;
use kernel_sys::{
    kernel_block_on_context, kernel_cycle_counter_frequency_hz, kernel_spawn_blocking_raw,
    kernel_spawn_detached_abi, kernel_spawn_joinable_abi, kernel_task_cancellation_guard, kernel_yield_now,
};
use kernel_types::arch::{Platform, PlatformInfo};
use kernel_types::async_ffi::FutureExt;
use kernel_types::runtime::{BlockOnContext, BlockOnThreadState, TaskCancellationGuard};
use spin::Mutex;

extern crate alloc;

pub use kernel_sync::completion::TaskOutcome;
pub fn task_cancellation_guard() -> TaskCancellationGuard {
    unsafe { kernel_task_cancellation_guard() }
}

/// Spawn an async task on the kernel executor (shared singleton in the kernel) and
/// return a join handle that can be awaited for completion.
pub fn spawn<F>(future: F) -> impl Future<Output = TaskOutcome<()>> + Send
where
    F: Future<Output = ()> + Send + 'static,
{
    let handle = unsafe { kernel_spawn_joinable_abi(future.into_abi()) };
    async move {
        if handle.await {
            TaskOutcome::Completed(())
        } else {
            TaskOutcome::Cancelled
        }
    }
}

/// Spawn a detached async task (fire-and-forget).
pub fn spawn_detached<F>(future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    unsafe { kernel_spawn_detached_abi(future.into_abi()) };
}

struct BlockOnActiveGuard<'a> {
    state: &'a BlockOnThreadState,
}

impl<'a> BlockOnActiveGuard<'a> {
    fn new(state: &'a BlockOnThreadState) -> Self {
        Self { state }
    }
}

impl Drop for BlockOnActiveGuard<'_> {
    fn drop(&mut self) {
        self.state.exit();
    }
}

pub fn block_on<F: Future>(future: F) -> F::Output {
    let BlockOnContext { state, waker } = unsafe { kernel_block_on_context() };

    if !state.try_enter() {
        panic!("reentrant kernel_api::runtime::block_on is not supported");
    }

    let _active = BlockOnActiveGuard::new(&state);
    state.clear_ready();

    kernel_executor::thread_state::drive_future(future, &waker, || {
        if !state.take_ready() {
            unsafe { kernel_yield_now() };
        }
    })
}

pub struct BlockingJoin<R> {
    state: Arc<Mutex<BlockingState<R>>>,
}

struct BlockingState<R> {
    result: Option<TaskOutcome<R>>,
    finished: bool,
    waker: Option<Waker>,
}

impl<R> Future for BlockingJoin<R> {
    type Output = TaskOutcome<R>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.state.lock();
        if let Some(result) = state.result.take() {
            return Poll::Ready(result);
        }
        assert!(!state.finished, "blocking result already consumed");
        match state.waker.as_mut() {
            Some(waker) => waker.clone_from(cx.waker()),
            None => state.waker = Some(cx.waker().clone()),
        }
        Poll::Pending
    }
}

impl<R> Drop for BlockingJoin<R> {
    fn drop(&mut self) {
        let waker = self.state.lock().waker.take();
        drop(waker);
    }
}

extern "C" fn blocking_trampoline<F, R>(ctx: usize, run: bool)
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let ptr = ctx as *mut (Arc<Mutex<BlockingState<R>>>, F);
    let (state, function) = *unsafe { Box::from_raw(ptr) };
    let result = if run {
        TaskOutcome::Completed(function())
    } else {
        drop(function);
        TaskOutcome::Cancelled
    };
    let waker = {
        let mut state = state.lock();
        state.result = Some(result);
        state.finished = true;
        state.waker.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

pub fn spawn_blocking<F, R>(func: F) -> BlockingJoin<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let state = Arc::new(Mutex::new(BlockingState {
        result: None,
        finished: false,
        waker: None,
    }));
    let pair = Box::new((state.clone(), func));
    let ctx = Box::into_raw(pair) as usize;
    unsafe {
        kernel_spawn_blocking_raw(blocking_trampoline::<F, R>, ctx);
    }
    BlockingJoin { state }
}

pub fn spawn_blocking_many<F, R>(funcs: Vec<F>) -> Vec<BlockingJoin<R>>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    if funcs.is_empty() {
        return Vec::new();
    }

    let mut joins = Vec::with_capacity(funcs.len());

    for f in funcs {
        joins.push(spawn_blocking(f));
    }

    joins
}

/// Best-effort steal of one blocking task from the kernel blocking pool.
pub fn try_steal_blocking_one() -> bool {
    unsafe { kernel_sys::try_steal_blocking_one() }
}

#[inline(always)]
pub fn cycle_counter() -> u64 {
    <Platform as PlatformInfo>::cycle_counter()
}

#[inline(always)]
pub fn cycle_counter_frequency_hz() -> u64 {
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe { kernel_cycle_counter_frequency_hz() }
}

pub struct KernelStopwatch {
    inner: Stopwatch,
}

impl KernelStopwatch {
    #[inline(always)]
    pub fn start() -> Self {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            let frequency_hz = kernel_cycle_counter_frequency_hz();
            Self {
                inner: Stopwatch::new(cycle_counter(), frequency_hz),
            }
        }
    }

    #[inline(always)]
    pub fn elapsed(&self) -> Duration {
        self.inner.elapsed_at(cycle_counter())
    }

    #[inline(always)]
    pub fn start_cycles(&self) -> u64 {
        self.inner.start_cycles()
    }

    #[inline(always)]
    pub fn cycle_counter_frequency_hz(&self) -> u64 {
        self.inner.cycle_counter_frequency_hz()
    }
}
