use alloc::sync::Arc;
use kernel_types::device::DeviceObject;
use alloc::vec::Vec;
use core::future::{Future, poll_fn};
use core::pin::{Pin, pin};
use core::task::{Context, Poll};
use core::time::Duration;
use crate::kernel_types::runtime::Stopwatch;
pub use kernel_executor::blocking_task::BlockingJoin;
use kernel_executor::blocking_task::PreparedBlocking;
use kernel_sys::{
    kernel_block_on_context, kernel_cycle_counter_frequency_hz, kernel_monotonic_ns, kernel_spawn_blocking_many_raw,
    kernel_spawn_blocking_raw, kernel_spawn_detached_abi, kernel_spawn_joinable_abi,
    kernel_task_cancellation_guard, kernel_timer_cancel, kernel_timer_poll, kernel_yield_now,
};
use kernel_types::arch::{Platform, PlatformInfo};
use kernel_types::async_ffi::FutureExt;
use kernel_types::error::DriverErrorKind;
use kernel_types::runtime::{BlockOnContext, BlockOnThreadState, TaskCancellationGuard};

extern crate alloc;

pub use kernel_sync::completion::TaskOutcome;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(u64);

impl Instant {
    pub fn now() -> Self {
        Self(cycle_counter())
    }

    pub fn after(duration: Duration) -> Self {
        let ticks = duration.as_nanos().saturating_mul(cycle_counter_frequency_hz() as u128)
            .div_ceil(1_000_000_000);
        Self((u128::from(Self::now().0) + ticks).min(u128::from(u64::MAX - 1)) as u64)
    }
}

pub struct Sleep {
    deadline: Instant,
    id: u64,
}

impl Future for Sleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.id = unsafe { kernel_timer_poll(self.deadline.0, self.id, cx.waker()) };
        if self.id == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if self.id != 0 {
            unsafe { kernel_timer_cancel(self.deadline.0, self.id) };
        }
    }
}

pub fn sleep_until(deadline: Instant) -> Sleep {
    Sleep { deadline, id: 0 }
}

pub fn sleep(duration: Duration) -> Sleep {
    sleep_until(Instant::after(duration))
}

pub async fn timeout<F: Future>(duration: Duration, future: F) -> Result<F::Output, DriverErrorKind> {
    let mut future = pin!(future);
    let mut timer = pin!(sleep(duration));
    poll_fn(|cx| {
        if let Poll::Ready(value) = future.as_mut().poll(cx) {
            return Poll::Ready(Ok(value));
        }
        timer.as_mut().poll(cx).map(|()| Err(DriverErrorKind::Timeout))
    }).await
}

pub fn spawn_owned<F, R>(context: &Arc<DeviceObject>, run: F) -> Result<(), DriverErrorKind>
where
    F: FnOnce(Arc<DeviceObject>) -> R + Send + 'static,
    R: Future<Output = ()> + Send + 'static,
{
    let owned = Arc::clone(context);
    let future = async move { run(owned).await };
    unsafe { kernel_sys::kernel_spawn_device_task(context, future.into_abi()) }
}
pub fn yield_now() {
    unsafe { kernel_yield_now() };
}

pub async fn yield_once() {
    let mut yielded = false;
    poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }).await
}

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
            yield_now();
        }
    })
}

pub fn spawn_blocking_owned<F, R>(device: &Arc<DeviceObject>, func: F) -> Result<BlockingJoin<R>, DriverErrorKind>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let (join, job) = PreparedBlocking::prepare(func);
    unsafe { kernel_sys::kernel_spawn_device_blocking_raw(device, job) }?;
    Ok(join)
}

pub fn spawn_blocking<F, R>(func: F) -> BlockingJoin<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let (join, job) = PreparedBlocking::prepare(func);
    unsafe { kernel_spawn_blocking_raw(job) };
    join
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
    let mut jobs = Vec::with_capacity(funcs.len());
    for func in funcs {
        let (join, job) = PreparedBlocking::prepare(func);
        joins.push(join);
        jobs.push(job);
    }
    unsafe { kernel_spawn_blocking_many_raw(jobs) };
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

#[inline]
pub fn monotonic_ns() -> u64 {
    #[cfg_attr(irq_check, irq::trusted(unsafe))]
    unsafe { kernel_monotonic_ns() }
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
