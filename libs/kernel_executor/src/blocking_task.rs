use crate::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use crate::sync::{Arc, Mutex};
use core::cell::UnsafeCell;
use core::future::Future;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::pin::Pin;
use core::ptr::{NonNull, null};
use core::task::{Context, Poll, Waker};
use kernel_sync::completion::TaskOutcome;

struct BlockingVtable {
    run: unsafe fn(*const BlockingMetadata),
    cancel: unsafe fn(*const BlockingMetadata),
    clone_owner: unsafe fn(*const BlockingMetadata),
}

#[repr(C)]
pub(crate) struct BlockingMetadata {
    vtable: &'static BlockingVtable,
    code_owner: Mutex<Option<Arc<dyn Send + Sync>>>,
    state: AtomicU8,
    pub(crate) domain_id: AtomicU64,
    pub(crate) registry_index: AtomicUsize,
}

#[repr(transparent)]
pub struct PreparedBlocking(NonNull<BlockingMetadata>);

unsafe impl Send for PreparedBlocking {}
unsafe impl Sync for PreparedBlocking {}

impl PreparedBlocking {
    pub fn code_addresses(&self) -> [usize; 2] {
        [self.metadata().vtable.run as usize, self.metadata().vtable.cancel as usize]
    }

    pub fn retain_code(&self, owner: Arc<dyn Send + Sync>) {
        *self.metadata().code_owner.lock() = Some(owner);
    }

    #[inline(always)]
    pub fn prepare<F, R>(function: F) -> (BlockingJoin<R>, Self)
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let task = Arc::new(SharedTask::new(function));
        let join = BlockingJoin::new(Arc::into_raw(task.clone()).cast(), drop_shared_task::<F, R>);
        let job = Self(unsafe { NonNull::new_unchecked(Arc::into_raw(task).cast_mut().cast()) });
        (join, job)
    }

    pub(crate) fn metadata(&self) -> &BlockingMetadata {
        unsafe { self.0.as_ref() }
    }

    pub(crate) fn clone_owner(&self) -> Self {
        unsafe { (self.metadata().vtable.clone_owner)(self.0.as_ptr()) };
        Self(self.0)
    }

    pub(crate) fn try_start_running(&self) -> bool {
        self.metadata()
            .state
            .compare_exchange(
                STATE_PENDING,
                STATE_RUNNING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub(crate) unsafe fn run_claimed(self) {
        let code_owner = self.metadata().code_owner.lock().clone();
        let run = self.metadata().vtable.run;
        unsafe { run(self.into_raw()) };
        drop(code_owner);
    }

    pub(crate) fn into_raw(self) -> *mut BlockingMetadata {
        ManuallyDrop::new(self).0.as_ptr()
    }

    pub(crate) unsafe fn from_raw(ptr: *mut BlockingMetadata) -> Self {
        Self(NonNull::new(ptr).expect("null blocking task"))
    }
}

impl Drop for PreparedBlocking {
    fn drop(&mut self) {
        let code_owner = self.metadata().code_owner.lock().clone();
        unsafe {
            (self.metadata().vtable.cancel)(self.0.as_ptr());
        }
        drop(code_owner);
    }
}

unsafe fn run_task<F: FnOnce() -> R, R>(ptr: *const BlockingMetadata) {
    let task = unsafe { Arc::from_raw(ptr.cast::<SharedTask<F, R>>()) };
    let function = unsafe { (*task.future.get()).take() }.expect("blocking func missing");
    task.header.store_result(function());
    if let Some(waker) = task.header.take_waker() {
        waker.wake();
    }
}

unsafe fn cancel_task<F, R>(ptr: *const BlockingMetadata) {
    let task = unsafe { Arc::from_raw(ptr.cast::<SharedTask<F, R>>()) };
    if task.header.try_start_running() {
        drop(unsafe { (*task.future.get()).take() });
        task.header
            .metadata
            .state
            .store(STATE_CANCELLED, Ordering::Release);
        if let Some(waker) = task.header.take_waker() {
            waker.wake();
        }
    }
}

unsafe fn clone_task<F, R>(ptr: *const BlockingMetadata) {
    unsafe { Arc::increment_strong_count(ptr.cast::<SharedTask<F, R>>()) };
}

const STATE_PENDING: u8 = 0;
const STATE_COMPLETE: u8 = 1;
const STATE_CONSUMED: u8 = 2;
const STATE_RUNNING: u8 = 3;
const STATE_CANCELLED: u8 = 4;

#[repr(C)]
pub(crate) struct SharedTaskHeader<R> {
    metadata: BlockingMetadata,
    result: UnsafeCell<MaybeUninit<R>>,
    waker: Mutex<Option<Waker>>,
}

impl<R> SharedTaskHeader<R> {
    fn new(vtable: &'static BlockingVtable) -> Self {
        Self {
            result: UnsafeCell::new(MaybeUninit::uninit()),
            metadata: BlockingMetadata {
                vtable,
                code_owner: Mutex::new(None),
                state: AtomicU8::new(STATE_PENDING),
                domain_id: AtomicU64::new(0),
                registry_index: AtomicUsize::new(0),
            },
            waker: Mutex::new(None),
        }
    }

    fn store_result(&self, result: R) {
        // SAFETY: Only the worker thread writes to result and it happens exactly once.
        unsafe {
            (*self.result.get()).write(result);
        }
        self.metadata.state.store(STATE_COMPLETE, Ordering::Release);
    }

    fn try_start_running(&self) -> bool {
        self.metadata
            .state
            .compare_exchange(
                STATE_PENDING,
                STATE_RUNNING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub(crate) fn take_result(&self) -> Option<TaskOutcome<R>> {
        let state = self.metadata.state.load(Ordering::Acquire);
        if state != STATE_COMPLETE && state != STATE_CANCELLED {
            return None;
        }

        self.metadata.state.store(STATE_CONSUMED, Ordering::Release);
        Some(if state == STATE_CANCELLED {
            TaskOutcome::Cancelled
        } else {
            TaskOutcome::Completed(unsafe { (*self.result.get()).assume_init_read() })
        })
    }

    fn register_waker(&self, waker: &Waker) {
        let mut guard = self.waker.lock();
        match guard.as_mut() {
            Some(current) => current.clone_from(waker),
            None => *guard = Some(waker.clone()),
        }
    }

    fn take_waker(&self) -> Option<Waker> {
        self.waker.lock().take()
    }

    fn drop_waker(&self) {
        self.waker.lock().take();
    }
}

#[repr(C)]
pub(crate) struct SharedTask<F, R> {
    pub(crate) header: SharedTaskHeader<R>,
    future: UnsafeCell<Option<F>>,
}

impl<F: FnOnce() -> R + Send + 'static, R: Send + 'static> SharedTask<F, R> {
    const VTABLE: BlockingVtable = BlockingVtable {
        run: run_task::<F, R>,
        cancel: cancel_task::<F, R>,
        clone_owner: clone_task::<F, R>,
    };

    pub(crate) fn new(func: F) -> Self {
        Self {
            header: SharedTaskHeader::new(&Self::VTABLE),
            future: UnsafeCell::new(Some(func)),
        }
    }
}

unsafe impl<F: Send, R: Send> Send for SharedTask<F, R> {}
unsafe impl<F: Send, R: Send> Sync for SharedTask<F, R> {}
unsafe impl<R: Send> Send for SharedTaskHeader<R> {}
unsafe impl<R: Send> Sync for SharedTaskHeader<R> {}

impl<R> Drop for SharedTaskHeader<R> {
    fn drop(&mut self) {
        if self.metadata.state.load(Ordering::Acquire) == STATE_COMPLETE {
            // SAFETY: result was initialized if state == COMPLETE.
            unsafe { (*self.result.get()).assume_init_drop() };
        }
        self.drop_waker();
    }
}

fn drop_shared_task<F, R>(ptr: *const SharedTaskHeader<R>) {
    // SAFETY: ptr was produced by Arc::into_raw on Arc<SharedTask<F, R>>.
    unsafe {
        drop(Arc::from_raw(ptr as *const SharedTask<F, R>));
    }
}

pub struct BlockingJoin<R> {
    ptr: *const SharedTaskHeader<R>,
    drop_fn: fn(*const SharedTaskHeader<R>),
}

impl<R> BlockingJoin<R> {
    fn new(ptr: *const SharedTaskHeader<R>, drop_fn: fn(*const SharedTaskHeader<R>)) -> Self {
        Self { ptr, drop_fn }
    }
}

impl<R> Drop for BlockingJoin<R> {
    fn drop(&mut self) {
        if self.ptr.is_null() {
            return;
        }
        unsafe { (&*self.ptr).drop_waker() };
        (self.drop_fn)(self.ptr);
        self.ptr = null();
    }
}

unsafe impl<R: Send + 'static> Send for BlockingJoin<R> {}
unsafe impl<R: Send + 'static> Sync for BlockingJoin<R> {}

impl<R: Send + 'static> Future for BlockingJoin<R> {
    type Output = TaskOutcome<R>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let header = unsafe { &*self.ptr };
        if let Some(res) = header.take_result() {
            return Poll::Ready(res);
        }

        header.register_waker(cx.waker());

        match header.take_result() {
            Some(res) => {
                // Result arrived after we registered the waker. Clear any stored
                // waker to avoid keeping an unnecessary ref alive.
                header.drop_waker();
                Poll::Ready(res)
            }
            _ => Poll::Pending,
        }
    }
}

#[cfg(all(test, any(loom, feature = "loom")))]
mod loom_tests {
    use super::*;
    use crate::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use crate::sync::{Arc, exhaustive_model};
    use crate::test_support::ModelWakeCounter;
    use core::task::Waker;
    use loom::thread::spawn;
    use std::sync;

    // Models two execution paths racing to run the same blocking task. The
    // PENDING -> RUNNING guard must allow exactly one path to store a result.
    #[test]
    fn loom_blocking_running_guard_allows_one_runner() {
        exhaustive_model(|| {
            let header = Arc::new(SharedTaskHeader::<usize>::new(
                &SharedTask::<fn() -> usize, usize>::VTABLE,
            ));
            let runs = Arc::new(AtomicUsize::new(0));

            let header_a = header.clone();
            let runs_a = runs.clone();
            let runner_a = spawn(move || {
                if header_a.try_start_running() {
                    runs_a.fetch_add(1, Ordering::AcqRel);
                    header_a.store_result(11);
                }
            });

            let header_b = header.clone();
            let runs_b = runs.clone();
            let runner_b = spawn(move || {
                if header_b.try_start_running() {
                    runs_b.fetch_add(1, Ordering::AcqRel);
                    header_b.store_result(22);
                }
            });

            runner_a.join().expect("runner A panicked");
            runner_b.join().expect("runner B panicked");

            assert_eq!(runs.load(Ordering::Acquire), 1);
            assert!(matches!(
                header.take_result(),
                Some(TaskOutcome::Completed(11 | 22))
            ));
        });
    }

    // Models BlockingJoin::poll racing with worker completion. If the join side
    // actually returns Pending, completion must have retained and woken its waker.
    #[test]
    fn loom_blocking_join_pending_poll_gets_completion_wake() {
        exhaustive_model(|| {
            let header = Arc::new(SharedTaskHeader::<usize>::new(
                &SharedTask::<fn() -> usize, usize>::VTABLE,
            ));
            let counter = sync::Arc::new(ModelWakeCounter {
                wakes: AtomicUsize::new(0),
            });
            let returned_pending = Arc::new(AtomicBool::new(false));
            let waker = Waker::from(counter.clone());

            let waiter_header = header.clone();
            let waiter_pending = returned_pending.clone();
            let waiter = spawn(move || {
                if waiter_header.take_result().is_none() {
                    waiter_header.register_waker(&waker);

                    if waiter_header.take_result().is_some() {
                        waiter_header.drop_waker();
                    } else {
                        waiter_pending.store(true, Ordering::Release);
                    }
                }
            });

            let worker_header = header.clone();
            let worker = spawn(move || {
                worker_header.store_result(33);
                if let Some(waker) = worker_header.take_waker() {
                    waker.wake();
                }
            });

            waiter.join().expect("waiter panicked");
            worker.join().expect("worker panicked");

            if returned_pending.load(Ordering::Acquire) {
                assert_eq!(counter.wakes.load(Ordering::Acquire), 1);
                assert_eq!(header.take_result(), Some(TaskOutcome::Completed(33)));
            }
        });
    }
}
