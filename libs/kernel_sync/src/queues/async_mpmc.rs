use core::pin::{Pin, pin};
use core::ptr::eq;
use core::future::poll_fn;
use core::task::{Context, Poll};
use crate::sync::atomic::{AtomicUsize, Ordering};
use crate::queues::waiter_queue::{self, WaiterQueue};
use crate::sync::SegQueue;
#[cfg(any(loom, feature = "loom"))]
use loom::thread::yield_now;
#[cfg(not(any(loom, feature = "loom")))]
use core::hint::spin_loop;

const CLOSED: usize = 1usize << (usize::BITS - 1);
const PRODUCER_MASK: usize = !CLOSED;
#[inline]
fn wait_for_producer() {
    #[cfg(any(loom, feature = "loom"))]
    yield_now();
    #[cfg(not(any(loom, feature = "loom")))]
    spin_loop();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsyncRecvError {
    Empty,
    Closed,
}

pub struct WaitRegistration<'a> {
    inner: waiter_queue::WaitRegistration<'a>,
    waiters: &'a WaiterQueue,
    finished: bool,
}

impl Drop for WaitRegistration<'_> {
    fn drop(&mut self) {
        if unsafe { Pin::new_unchecked(&mut self.inner) }.remove() && !self.finished {
            self.waiters.notify_one();
        }
    }
}

pub struct AsyncMpmcQueue<T> {
    queue: SegQueue<T>,
    waiters: WaiterQueue,
    state: AtomicUsize,
}

impl<T> AsyncMpmcQueue<T> {
    pub fn new() -> Self {
        Self {
            queue: SegQueue::new(),
            waiters: WaiterQueue::new(),
            state: AtomicUsize::new(0),
        }
    }

    pub fn registration(&self) -> WaitRegistration<'_> {
        WaitRegistration {
            inner: self.waiters.registration(),
            waiters: &self.waiters,
            finished: false,
        }
    }

    pub async fn recv(&self) -> Result<T, AsyncRecvError> {
        let mut registration = pin!(self.registration());
        poll_fn(|cx| self.poll_pop(registration.as_mut(), cx)).await
    }

    fn reserve_producer(&self) -> bool {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            if state & CLOSED != 0 {
                return false;
            }
            assert!(
                state & PRODUCER_MASK != PRODUCER_MASK,
                "too many active producers"
            );
            match self.state.compare_exchange_weak(
                state,
                state + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => state = next,
            }
        }
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn push(&self, value: T) -> Result<(), T> {
        if !self.reserve_producer() {
            return Err(value);
        }

        self.queue.push(value);
        self.state.fetch_sub(1, Ordering::Release);
        self.waiters.notify_one();
        Ok(())
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn try_pop(&self) -> Result<T, AsyncRecvError> {
        if let Some(value) = self.queue.pop() {
            return Ok(value);
        }
        if self.is_closed() {
            Err(AsyncRecvError::Closed)
        } else {
            Err(AsyncRecvError::Empty)
        }
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn poll_pop(
        &self,
        registration: Pin<&mut WaitRegistration<'_>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<T, AsyncRecvError>> {
        let registration = unsafe { registration.get_unchecked_mut() };
        assert!(eq(&self.waiters, registration.waiters));
        assert!(!registration.finished);
        let result = unsafe { Pin::new_unchecked(&mut registration.inner) }.poll_until(cx, || {
            match self.try_pop() {
                Ok(value) => Some(Ok(value)),
                Err(AsyncRecvError::Closed) => Some(Err(AsyncRecvError::Closed)),
                Err(AsyncRecvError::Empty) => None,
            }
        });
        registration.finished = result.is_ready();
        result
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn shutdown(&self) {
        self.state.fetch_or(CLOSED, Ordering::AcqRel);
        while self.state.load(Ordering::Acquire) & PRODUCER_MASK != 0 {
            wait_for_producer();
        }
        while self.queue.pop().is_some() {}
        self.waiters.notify_all();
    }

    pub fn is_closed(&self) -> bool {
        self.state.load(Ordering::Acquire) & CLOSED != 0
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

impl<T> Default for AsyncMpmcQueue<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for AsyncMpmcQueue<T> {
    #[cfg_attr(irq_check, irq::forbidden)]
    fn drop(&mut self) {
        while self.queue.pop().is_some() {}
    }
}

#[cfg(all(test, feature = "std", not(any(loom, feature = "loom"))))]
mod tests {
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::pin::pin;
    use core::task::{Context, Waker};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use super::{AsyncMpmcQueue, AsyncRecvError};

    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn fifo_and_shutdown() {
        let queue = AsyncMpmcQueue::new();
        queue.push(1).unwrap();
        queue.push(2).unwrap();
        assert_eq!(queue.try_pop(), Ok(1));
        assert_eq!(queue.try_pop(), Ok(2));
        assert_eq!(queue.try_pop(), Err(AsyncRecvError::Empty));
        queue.shutdown();
        assert_eq!(queue.try_pop(), Err(AsyncRecvError::Closed));
        assert_eq!(queue.push(3), Err(3));
    }

    #[test]
    fn enqueue_wakes_one_armed_receiver() {
        let queue = AsyncMpmcQueue::<usize>::new();
        let mut first = pin!(queue.registration());
        let mut second = pin!(queue.registration());
        let first_count = Arc::new(Counter(AtomicUsize::new(0)));
        let second_count = Arc::new(Counter(AtomicUsize::new(0)));
        let first_waker = Waker::from(first_count.clone());
        let second_waker = Waker::from(second_count.clone());

        assert!(
            queue
                .poll_pop(first.as_mut(), &mut Context::from_waker(&first_waker))
                .is_pending()
        );
        assert!(
            queue
                .poll_pop(second.as_mut(), &mut Context::from_waker(&second_waker))
                .is_pending()
        );
        queue.push(7).unwrap();

        assert_eq!(first_count.0.load(Ordering::Relaxed), 1);
        assert_eq!(second_count.0.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn repeated_poll_does_not_duplicate_registration() {
        let queue = AsyncMpmcQueue::<usize>::new();
        let mut registration = pin!(queue.registration());
        let count = Arc::new(Counter(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);

        assert!(queue.poll_pop(registration.as_mut(), &mut cx).is_pending());
        assert!(queue.poll_pop(registration.as_mut(), &mut cx).is_pending());
        queue.push(1).unwrap();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
    }
}
