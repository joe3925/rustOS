use alloc::vec;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::mem::{align_of, size_of};
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use crate::async_ffi::{AbiFuture, FutureExt};
use crate::global_async::{ExecutorDomainConfig, GlobalAsyncExecutor};
use crate::runtime::operations as runtime;
use crate::runtime::operations::{
    JoinAll, TaskOutcome, block_on, spawn_detached, spawn_detached_in_executor_domain,
    spawn, spawn_in_executor_domain,
};
use crate::test_support::{
    BASELINE_FUTURE_ALIGN, LARGE_FUTURE_THRESHOLD, DropMarker, WakeSignal, counting_waker, poll_once, TestExecutorPlatform, global_runtime_lock, init_threaded_runtime, stress_task_count, wait_until,
};
use std::thread;
use std::sync::Mutex;
use std::time::Duration;

#[test]
fn owned_spawn_returns_results() {
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    let explicit = runtime::spawn::<TestExecutorPlatform, _, _>(
        async { 41usize },
    );
    assert_eq!(
        block_on::<TestExecutorPlatform, _>(explicit),
        TaskOutcome::Completed(41)
    );

    assert_eq!(
        block_on::<TestExecutorPlatform, _>(spawn::<TestExecutorPlatform, _, _>(async { 42usize })),
        TaskOutcome::Completed(42)
    );
}

struct WakeOnce {
    polls: Arc<AtomicUsize>,
    value: usize,
}

impl Future for WakeOnce {
    type Output = usize;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.polls.fetch_add(1, Ordering::AcqRel) == 0 {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(this.value)
        }
    }
}

struct YieldMany {
    remaining: usize,
    value: usize,
}

impl Future for YieldMany {
    type Output = usize;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.remaining == 0 {
            Poll::Ready(this.value)
        } else {
            this.remaining -= 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

struct ExternalWakeFuture {
    started: bool,
    ready: Arc<AtomicBool>,
}

impl Future for ExternalWakeFuture {
    type Output = usize;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.ready.load(Ordering::Acquire) {
            return Poll::Ready(1);
        }

        if !this.started {
            this.started = true;
            let ready = this.ready.clone();
            let waker = cx.waker().clone();
            thread::spawn(move || {
                ready.store(true, Ordering::Release);
                waker.wake();
            });
        }

        Poll::Pending
    }
}

struct LargeJoinFuture {
    _padding: [u8; LARGE_FUTURE_THRESHOLD + 1],
    value: usize,
}

impl Future for LargeJoinFuture {
    type Output = usize;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(self.value)
    }
}

#[repr(align(16))]
struct OverAlignedJoinFuture {
    value: usize,
}

impl Future for OverAlignedJoinFuture {
    type Output = usize;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(self.value)
    }
}

struct LargeDetachedFuture {
    _padding: [u8; 4097],
    counter: Arc<AtomicUsize>,
}

impl Future for LargeDetachedFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.counter.fetch_add(1, Ordering::AcqRel);
        Poll::Ready(())
    }
}

struct LargeCountingJoinFuture {
    _padding: [u8; LARGE_FUTURE_THRESHOLD + 1],
    counter: Arc<AtomicUsize>,
    value: usize,
}

impl Future for LargeCountingJoinFuture {
    type Output = usize;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.counter.fetch_add(1, Ordering::AcqRel);
        Poll::Ready(self.value)
    }
}

struct LargeResult([usize; 128]);

struct ControlledFuture<T> {
    ready: Arc<AtomicBool>,
    child_waker: Arc<Mutex<Option<Waker>>>,
    completed: Arc<AtomicUsize>,
    value: Option<T>,
}

impl<T> Unpin for ControlledFuture<T> {}

impl<T> ControlledFuture<T> {
    fn new(
        ready: Arc<AtomicBool>,
        child_waker: Arc<Mutex<Option<Waker>>>,
        completed: Arc<AtomicUsize>,
        value: T,
    ) -> Self {
        Self {
            ready,
            child_waker,
            completed,
            value: Some(value),
        }
    }
}

impl<T> Future for ControlledFuture<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.ready.load(Ordering::Acquire) {
            this.completed.fetch_add(1, Ordering::AcqRel);
            Poll::Ready(
                this.value
                    .take()
                    .expect("controlled future polled after ready"),
            )
        } else {
            *this
                .child_waker
                .lock()
                .expect("controlled future waker lock") = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

struct LargeControlledFuture<T> {
    inner: ControlledFuture<T>,
    _padding: [u8; LARGE_FUTURE_THRESHOLD + 1],
}

impl<T> Unpin for LargeControlledFuture<T> {}

impl<T> Future for LargeControlledFuture<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll(cx)
    }
}

fn take_child_waker(slot: &Arc<Mutex<Option<Waker>>>) -> Waker {
    slot.lock()
        .expect("controlled future waker lock")
        .take()
        .expect("controlled future did not register waker")
}

// This test exists to keep the zero-scheduling fast path honest: a ready future
// should complete without requiring the platform or global executor to be initialized.
#[test]
fn block_on_returns_immediately_for_ready_future() {
    assert_eq!(
        block_on::<TestExecutorPlatform, _>(async { 123usize }),
        123
    );
}

// This test exists to cover JoinAll's local polling contract. It proves that a
// child wake causes the parent future to be polled again and preserves result order.
#[test]
fn join_all_polls_ready_queue_after_child_wakes_parent() {
    let polls = Arc::new(AtomicUsize::new(0));
    let wake_count = Arc::new(AtomicUsize::new(0));
    let waker = counting_waker(wake_count.clone());
    let mut join_all = JoinAll::new(vec![
        WakeOnce {
            polls: polls.clone(),
            value: 10,
        },
        WakeOnce {
            polls: polls.clone(),
            value: 20,
        },
    ]);

    assert!(matches!(poll_once(&mut join_all, &waker), Poll::Pending));
    assert_eq!(polls.load(Ordering::Acquire), 2);
    assert!(wake_count.load(Ordering::Acquire) >= 1);

    match poll_once(&mut join_all, &waker) {
        Poll::Ready(values) => assert_eq!(values, Vec::from([10, 20])),
        Poll::Pending => panic!("JoinAll stayed pending after children woke it"),
    }
}

// This test exists to exercise JoinHandle storage selection under the real test
// thread pool: inline futures, oversized futures, oversized results, and
// over-aligned futures all have to complete through the same public spawn API.
#[test]
fn spawn_joinhandle_completes_small_and_large_heap_storage_paths() {
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    assert!(size_of::<LargeJoinFuture>() > LARGE_FUTURE_THRESHOLD);
    assert!(size_of::<LargeResult>() > LARGE_FUTURE_THRESHOLD);
    assert!(align_of::<OverAlignedJoinFuture>() > BASELINE_FUTURE_ALIGN);

    let result = block_on::<TestExecutorPlatform, _>(async {
        let small = spawn::<TestExecutorPlatform, _, _>(async { 11usize });
        let large_future = spawn::<TestExecutorPlatform, _, _>(LargeJoinFuture {
            _padding: [0; LARGE_FUTURE_THRESHOLD + 1],
            value: 22,
        });
        let large_result = spawn::<TestExecutorPlatform, _, _>(async {
            LargeResult([33usize; 128])
        });
        let over_aligned =
            spawn::<TestExecutorPlatform, _, _>(OverAlignedJoinFuture {
                value: 44,
            });

        (
            small.await.expect("small task cancelled"),
            large_future.await.expect("large future cancelled"),
            large_result.await.expect("large result cancelled"),
            over_aligned.await.expect("aligned task cancelled"),
        )
    });

    let (small, large_future, large_result, over_aligned) = result;
    assert_eq!(small, 11);
    assert_eq!(large_future, 22);
    assert_eq!(large_result.0[0], 33);
    assert_eq!(large_result.0[127], 33);
    assert_eq!(over_aligned, 44);
}

fn assert_pending_join_wakes<F>(wrap: impl FnOnce(ControlledFuture<usize>) -> F)
where
    F: Future<Output = usize> + Send + 'static,
{
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    let ready = Arc::new(AtomicBool::new(false));
    let child_waker = Arc::new(Mutex::new(None));
    let completed = Arc::new(AtomicUsize::new(0));
    let mut handle = spawn::<TestExecutorPlatform, _, _>(wrap(ControlledFuture::new(
        ready.clone(),
        child_waker.clone(),
        completed.clone(),
        77usize,
    )));

    let join_wake = WakeSignal::new();
    assert!(matches!(
        poll_once(&mut handle, &join_wake.waker()),
        Poll::Pending
    ));

    wait_until(Duration::from_secs(10), || {
        child_waker
            .lock()
            .expect("controlled future waker lock")
            .is_some()
    });

    ready.store(true, Ordering::Release);
    take_child_waker(&child_waker).wake();

    assert!(
        join_wake.wait_for_wakes(1, Duration::from_secs(10)),
        "JoinHandle was not woken after its child completed"
    );
    assert_eq!(completed.load(Ordering::Acquire), 1);
    assert!(matches!(
        poll_once(&mut handle, &join_wake.waker()),
        Poll::Ready(TaskOutcome::Completed(77))
    ));
}

fn assert_latest_join_waiter<F>(wrap: impl FnOnce(ControlledFuture<usize>) -> F)
where
    F: Future<Output = usize> + Send + 'static,
{
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    let ready = Arc::new(AtomicBool::new(false));
    let child_waker = Arc::new(Mutex::new(None));
    let completed = Arc::new(AtomicUsize::new(0));
    let mut handle = spawn::<TestExecutorPlatform, _, _>(wrap(ControlledFuture::new(
        ready.clone(),
        child_waker.clone(),
        completed,
        99usize,
    )));

    let stale_waiter = WakeSignal::new();
    let latest_waiter = WakeSignal::new();

    assert!(matches!(
        poll_once(&mut handle, &stale_waiter.waker()),
        Poll::Pending
    ));
    assert!(matches!(
        poll_once(&mut handle, &latest_waiter.waker()),
        Poll::Pending
    ));

    wait_until(Duration::from_secs(10), || {
        child_waker
            .lock()
            .expect("controlled future waker lock")
            .is_some()
    });

    ready.store(true, Ordering::Release);
    take_child_waker(&child_waker).wake();

    assert!(
        latest_waiter.wait_for_wakes(1, Duration::from_secs(10)),
        "latest JoinHandle waiter was not woken"
    );
    assert_eq!(
        stale_waiter.wake_count(),
        0,
        "stale JoinHandle waiter was woken after replacement"
    );
    assert!(matches!(
        poll_once(&mut handle, &latest_waiter.waker()),
        Poll::Ready(TaskOutcome::Completed(99))
    ));
}

fn assert_completed_join_drops_result<F>(wrap: impl FnOnce(ControlledFuture<DropMarker>) -> F)
where
    F: Future<Output = DropMarker> + Send + 'static,
{
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    let ready = Arc::new(AtomicBool::new(false));
    let child_waker = Arc::new(Mutex::new(None));
    let completed = Arc::new(AtomicUsize::new(0));
    let drops = Arc::new(AtomicUsize::new(0));
    let mut handle = spawn::<TestExecutorPlatform, _, _>(wrap(ControlledFuture::new(
        ready.clone(),
        child_waker.clone(),
        completed.clone(),
        DropMarker {
            drops: drops.clone(),
        },
    )));

    let join_wake = WakeSignal::new();
    assert!(matches!(
        poll_once(&mut handle, &join_wake.waker()),
        Poll::Pending
    ));
    wait_until(Duration::from_secs(10), || {
        child_waker
            .lock()
            .expect("controlled future waker lock")
            .is_some()
    });

    ready.store(true, Ordering::Release);
    take_child_waker(&child_waker).wake();
    assert!(
        join_wake.wait_for_wakes(1, Duration::from_secs(10)),
        "JoinHandle did not wake after storing an unconsumed result"
    );
    assert_eq!(completed.load(Ordering::Acquire), 1);

    drop(handle);

    wait_until(Duration::from_secs(10), || {
        drops.load(Ordering::Acquire) == 1
    });
}

fn assert_pending_join_drops_result<F>(wrap: impl FnOnce(ControlledFuture<DropMarker>) -> F)
where
    F: Future<Output = DropMarker> + Send + 'static,
{
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    let ready = Arc::new(AtomicBool::new(false));
    let child_waker = Arc::new(Mutex::new(None));
    let completed = Arc::new(AtomicUsize::new(0));
    let drops = Arc::new(AtomicUsize::new(0));
    let mut handle = spawn::<TestExecutorPlatform, _, _>(wrap(ControlledFuture::new(
        ready.clone(),
        child_waker.clone(),
        completed.clone(),
        DropMarker {
            drops: drops.clone(),
        },
    )));

    let join_wake = WakeSignal::new();
    assert!(matches!(
        poll_once(&mut handle, &join_wake.waker()),
        Poll::Pending
    ));
    wait_until(Duration::from_secs(10), || {
        child_waker
            .lock()
            .expect("controlled future waker lock")
            .is_some()
    });

    drop(handle);
    ready.store(true, Ordering::Release);
    take_child_waker(&child_waker).wake();

    wait_until(Duration::from_secs(10), || {
        completed.load(Ordering::Acquire) == 1 && drops.load(Ordering::Acquire) == 1
    });
}

// This test exists to make the JoinHandle wake contract explicit for slab-backed
// tasks. After a handle returns Pending, the test waits for the registered waker
// instead of relying on block_on or JoinAll to poll in a loop.
#[test]
fn slab_joinhandle_pending_poll_wakes_registered_waiter_on_completion() {
    assert_pending_join_wakes(|future| future);
}

#[test]
fn joinhandle_pending_poll_wakes_registered_waiter_on_completion() {
    assert_pending_join_wakes(|inner| LargeControlledFuture {
        inner,
        _padding: [0; LARGE_FUTURE_THRESHOLD + 1],
    });
}

// This test protects waker replacement on slab-backed JoinHandles. If a pending
// handle is polled by a new task, completion must wake the newest waiter and not
// a stale waker left over from an earlier poll.
#[test]
fn slab_joinhandle_completion_uses_latest_registered_waiter() {
    assert_latest_join_waiter(|future| future);
}

#[test]
fn joinhandle_completion_uses_latest_registered_waiter() {
    assert_latest_join_waiter(|inner| LargeControlledFuture {
        inner,
        _padding: [0; LARGE_FUTURE_THRESHOLD + 1],
    });
}

// This test covers the slab-backed completed-but-unawaited cleanup path. A task
// result stored in the slab must be dropped exactly once when its JoinHandle is
// dropped without consuming the result.
#[test]
fn dropping_completed_slab_joinhandle_drops_unconsumed_result_once() {
    assert_completed_join_drops_result(|future| future);
}

// This test covers the slab-backed pending-then-dropped cleanup path. Dropping
// the JoinHandle must not cancel the task, and the later unconsumed result must
// still be dropped exactly once when the slot is released.
#[test]
fn dropping_pending_slab_joinhandle_drops_result_after_task_finishes() {
    assert_pending_join_drops_result(|future| future);
}

#[test]
fn dropping_completed_joinhandle_drops_unconsumed_result_once() {
    assert_completed_join_drops_result(|inner| LargeControlledFuture {
        inner,
        _padding: [0; LARGE_FUTURE_THRESHOLD + 1],
    });
}

#[test]
fn dropping_pending_joinhandle_drops_result_after_task_finishes() {
    assert_pending_join_drops_result(|inner| LargeControlledFuture {
        inner,
        _padding: [0; LARGE_FUTURE_THRESHOLD + 1],
    });
}

// This test covers the slab JoinHandle double-poll guard. Once the result has
// been consumed, polling the same handle again is a caller bug and must panic
// instead of reading freed slot storage.
#[test]
#[should_panic(expected = "JoinHandle polled after completion")]
fn slab_joinhandle_panics_when_polled_after_completion() {
    let guard = global_runtime_lock();
    init_threaded_runtime();

    let mut handle = spawn::<TestExecutorPlatform, _, _>(async { 5usize });
    assert_eq!(
        block_on::<TestExecutorPlatform, _>(async { (&mut handle).await }),
        TaskOutcome::Completed(5)
    );
    drop(guard);

    let wake_count = Arc::new(AtomicUsize::new(0));
    let waker = counting_waker(wake_count);
    let _ = poll_once(&mut handle, &waker);
}

// This test covers JoinAll's empty-input contract. An empty JoinAll should be
// immediately ready and should not wake its parent just to make progress.
#[test]
fn join_all_empty_is_ready_without_parent_wake() {
    let wake_count = Arc::new(AtomicUsize::new(0));
    let waker = counting_waker(wake_count.clone());
    let mut join_all = JoinAll::new(Vec::<WakeOnce>::new());

    match poll_once(&mut join_all, &waker) {
        Poll::Ready(values) => assert!(values.is_empty()),
        Poll::Pending => panic!("empty JoinAll returned Pending"),
    }

    assert_eq!(wake_count.load(Ordering::Acquire), 0);
}

// This test exists to stress runtime scheduling across all configured shards.
// Every task yields several times, forcing wake-by-ref, requeue, JoinHandle, and
// JoinAll paths to cooperate while many tasks are in flight.
#[test]
fn many_joinable_tasks_reschedule_across_core_count_shards() {
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    let tasks = stress_task_count(256);
    let expected = tasks * (tasks - 1) / 2;

    let results = block_on::<TestExecutorPlatform, _>(async {
        let handles = (0..tasks)
            .map(|i| {
                spawn::<TestExecutorPlatform, _, _>(YieldMany {
                    remaining: i % 5,
                    value: i,
                })
            })
            .collect();
        JoinAll::new(handles).await
    });

    assert_eq!(results.len(), tasks);
    assert_eq!(
        results
            .into_iter()
            .map(|value| value.expect("task cancelled"))
            .sum::<usize>(),
        expected
    );
}

#[test]
fn spawn_detached_runs_small_and_large_heap_futures() {
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    assert!(size_of::<LargeDetachedFuture>() > 4096);

    let counter = Arc::new(AtomicUsize::new(0));
    let small_tasks = stress_task_count(128);

    for _ in 0..small_tasks {
        let counter = counter.clone();
        spawn_detached::<TestExecutorPlatform, _>(async move {
            counter.fetch_add(1, Ordering::AcqRel);
        });
    }

    spawn_detached::<TestExecutorPlatform, _>(LargeDetachedFuture {
        _padding: [0; 4097],
        counter: counter.clone(),
    });

    wait_until(Duration::from_secs(10), || {
        counter.load(Ordering::Acquire) == small_tasks + 1
    });
}

#[test]
fn dropping_joinhandles_does_not_cancel_queued_work() {
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    let completed = Arc::new(AtomicUsize::new(0));

    let small_completed = completed.clone();
    let small = spawn::<TestExecutorPlatform, _, _>(async move {
        small_completed.fetch_add(1, Ordering::AcqRel);
        1usize
    });

    let large = spawn::<TestExecutorPlatform, _, _>(LargeCountingJoinFuture {
        _padding: [0; LARGE_FUTURE_THRESHOLD + 1],
        counter: completed.clone(),
        value: 2,
    });

    drop(small);
    drop(large);

    wait_until(Duration::from_secs(10), || {
        completed.load(Ordering::Acquire) == 2
    });
}

// This test exists to cover the RawWaker path where a task is woken by a
// different host thread after returning Pending.
#[test]
fn externally_woken_future_is_rescheduled_by_executor_waker() {
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    let ready = Arc::new(AtomicBool::new(false));
    let value = block_on::<TestExecutorPlatform, _>(async {
        spawn::<TestExecutorPlatform, _, _>(ExternalWakeFuture {
            started: false,
            ready,
        })
        .await
    });

    assert_eq!(value, TaskOutcome::Completed(1));
}

// This test exists to cover the ABI spawn entrypoint used by external crates.
// It verifies that an owned AbiFuture is accepted, scheduled as detached work,
// and driven to completion by the same executor backend.
#[test]
fn abi_spawn_internal_runs_owned_abi_future() {
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    let completed = Arc::new(AtomicUsize::new(0));
    let completed_for_future = completed.clone();
    block_on::<TestExecutorPlatform, _>(spawn::<
        TestExecutorPlatform,
        _,
        _,
    >(async move {
        let future = async move {
            completed_for_future.fetch_add(1, Ordering::AcqRel);
        }
        .into_abi();
        spawn_detached::<TestExecutorPlatform, _>(
            future,
        );
    }));

    wait_until(Duration::from_secs(10), || {
        completed.load(Ordering::Acquire) == 1
    });
}

struct ContextRecordingFuture {
    seen_context: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}

impl Future for ContextRecordingFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.seen_context
            .store((cx as *mut Context<'_>) as usize, Ordering::Release);
        Poll::Ready(())
    }
}

impl Drop for ContextRecordingFuture {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::AcqRel);
    }
}

struct RootAbiProbe {
    parent_context: Arc<AtomicUsize>,
    child_context: Arc<AtomicUsize>,
    child_drops: Arc<AtomicUsize>,
    child: Option<AbiFuture<'static, ()>>,
}

impl Future for RootAbiProbe {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.parent_context
            .store((cx as *mut Context<'_>) as usize, Ordering::Release);
        if self.child.is_none() {
            self.child = Some(
                ContextRecordingFuture {
                    seen_context: self.child_context.clone(),
                    drops: self.child_drops.clone(),
                }
                .into_abi(),
            );
        }
        Pin::new(self.child.as_mut().unwrap()).poll(cx)
    }
}

#[test]
fn abi_future_polls_inline_with_exact_parent_context() {
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    let domain = GlobalAsyncExecutor::<TestExecutorPlatform>::global()
        .create_executor_domain(ExecutorDomainConfig::default());
    let parent_context = Arc::new(AtomicUsize::new(0));
    let child_context = Arc::new(AtomicUsize::new(0));
    let child_drops = Arc::new(AtomicUsize::new(0));

    block_on::<TestExecutorPlatform, _>(spawn_in_executor_domain::<TestExecutorPlatform, _, _>(
        &domain,
        RootAbiProbe {
            parent_context: parent_context.clone(),
            child_context: child_context.clone(),
            child_drops: child_drops.clone(),
            child: None,
        },
    ));

    GlobalAsyncExecutor::<TestExecutorPlatform>::global()
        .destroy_executor_domain(domain.id())
        .unwrap();
    wait_until(Duration::from_secs(5), || {
        GlobalAsyncExecutor::<TestExecutorPlatform>::global().get_executor_domain(domain.id()).is_none()
    });
    assert_eq!(
        parent_context.load(Ordering::Acquire),
        child_context.load(Ordering::Acquire)
    );
    assert_eq!(child_drops.load(Ordering::Acquire), 1);
}

#[test]
fn spawn_in_executor_domain_completes_joinhandle() {
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    let domain = GlobalAsyncExecutor::<TestExecutorPlatform>::global()
        .create_executor_domain(ExecutorDomainConfig::default());

    let value = block_on::<TestExecutorPlatform, _>(async {
        spawn_in_executor_domain::<TestExecutorPlatform, _, _>(
            &domain,
            async { 1234usize },
        )
        .await
    });
    assert_eq!(value, TaskOutcome::Completed(1234));

    GlobalAsyncExecutor::<TestExecutorPlatform>::global()
        .destroy_executor_domain(domain.id())
        .unwrap();
    wait_until(Duration::from_secs(10), || {
        GlobalAsyncExecutor::<TestExecutorPlatform>::global().get_executor_domain(domain.id()).is_none()
    });
}

#[test]
fn spawn_detached_in_executor_domain_executes_work() {
    let _guard = global_runtime_lock();
    init_threaded_runtime();

    let domain = GlobalAsyncExecutor::<TestExecutorPlatform>::global()
        .create_executor_domain(ExecutorDomainConfig::default());
    let counter = Arc::new(AtomicUsize::new(0));
    let counter_for_task = counter.clone();

    spawn_detached_in_executor_domain::<TestExecutorPlatform, _>(
        &domain,
        async move {
        counter_for_task.fetch_add(1, Ordering::AcqRel);
    },
    );

    wait_until(Duration::from_secs(10), || {
        counter.load(Ordering::Acquire) == 1
    });

    GlobalAsyncExecutor::<TestExecutorPlatform>::global()
        .destroy_executor_domain(domain.id())
        .unwrap();
    wait_until(Duration::from_secs(10), || {
        GlobalAsyncExecutor::<TestExecutorPlatform>::global().get_executor_domain(domain.id()).is_none()
    });
}
