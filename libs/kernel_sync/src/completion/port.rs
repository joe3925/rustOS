use crate::sync::Arc;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::hint;
use core::pin::pin;
use crate::channels::mpmc::{RecvError, TryRecvError};
use crate::completion::{CompletionPermit, TaskCompletion};
use crate::platform::contract::Platform;
use crate::queues::bounded_mpmc::{BoundedMpmcPopError, BoundedMpmcPushError, MpmcRing};
use crate::queues::slot_wait_queue::{
    SlotWaitQueue, SlotWaitQueueEnqueue, SlotWaitQueueError,
};
use crate::queues::waiter_queue::WaiterQueue;
use crate::sync::RwLock;
#[cfg(any(loom, feature = "loom"))]
use crate::sync::atomic::AtomicTryUpdate;
use crate::sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence};

struct PortChunk<T> {
    queue: MpmcRing<TaskCompletion<T>>,
    available: AtomicUsize,
    capacity: usize,
}

impl<T> PortChunk<T> {
    fn try_new(capacity: usize) -> Result<Arc<Self>, PortResizeError> {
        let chunk = Self {
            queue: MpmcRing::try_new(capacity).map_err(|_| PortResizeError::AllocationFailed)?,
            available: AtomicUsize::new(capacity),
            capacity,
        };
        #[cfg(not(any(loom, feature = "loom")))]
        { Arc::try_new(chunk).map_err(|_| PortResizeError::AllocationFailed) }
        #[cfg(any(loom, feature = "loom"))]
        { Ok(Arc::new(chunk)) }
    }

    fn is_idle(&self) -> bool {
        self.available.load(Ordering::Acquire) == self.capacity && self.queue.is_empty()
    }
}

pub struct CompletionPort<P: Platform, T> {
    chunks: RwLock<Vec<Arc<PortChunk<T>>>>,
    waiters: SlotWaitQueue<P>,
    async_waiters: WaiterQueue,
    chunk_capacity: usize,
    capacity: AtomicUsize,
    reserve_hint: AtomicUsize,
    recv_hint: AtomicUsize,
    closed: AtomicBool,
}

pub struct PortPermit<P: Platform, T> {
    port: Arc<CompletionPort<P, T>>,
    chunk: Arc<PortChunk<T>>,
    credits: usize,
}

pub struct PortPermits<P: Platform, T> {
    reserved: Option<PortPermit<P, T>>,
}

impl<P: Platform, T> Iterator for PortPermits<P, T> {
    type Item = PortPermit<P, T>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let reserved = self.reserved.as_mut()?;
        if reserved.credits == 1 {
            return self.reserved.take();
        }
        reserved.credits -= 1;
        Some(PortPermit {
            port: reserved.port.clone(),
            chunk: reserved.chunk.clone(),
            credits: 1,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.reserved.as_ref().map_or(0, |permit| permit.credits);
        (n, Some(n))
    }
}

impl<P: Platform, T> ExactSizeIterator for PortPermits<P, T> {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortReserveError {
    Closed,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortResizeError {
    Closed,
    AllocationFailed,
    CapacityOverflow,
    InvalidTarget,
    InUse,
}

impl<P: Platform, T: Send + 'static> CompletionPort<P, T> {
    pub fn new(initial_capacity: usize, chunk_capacity: usize) -> Arc<Self> {
        Self::try_new(initial_capacity, chunk_capacity).expect("completion port allocation failed")
    }

    pub fn try_new(initial_capacity: usize, chunk_capacity: usize) -> Result<Arc<Self>, PortResizeError> {
        if initial_capacity == 0 || !(1..=isize::MAX as usize).contains(&chunk_capacity) {
            return Err(PortResizeError::InvalidTarget);
        }
        let count = initial_capacity.div_ceil(chunk_capacity);
        let initial_capacity = count.checked_mul(chunk_capacity).ok_or(PortResizeError::CapacityOverflow)?;
        let mut chunks = Vec::new();
        chunks.try_reserve_exact(count).map_err(|_| PortResizeError::AllocationFailed)?;
        for _ in 0..count {
            chunks.push(PortChunk::try_new(chunk_capacity)?);
        }
        let port = Self {
            chunks: RwLock::new(chunks),
            waiters: SlotWaitQueue::try_new_chunked(chunk_capacity, chunk_capacity)
                .map_err(|_| PortResizeError::AllocationFailed)?,
            async_waiters: WaiterQueue::new(),
            chunk_capacity,
            capacity: AtomicUsize::new(initial_capacity),
            reserve_hint: AtomicUsize::new(0),
            recv_hint: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        };
        #[cfg(not(any(loom, feature = "loom")))]
        { Arc::try_new(port).map_err(|_| PortResizeError::AllocationFailed) }
        #[cfg(any(loom, feature = "loom"))]
        { Ok(Arc::new(port)) }
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn try_reserve(self: &Arc<Self>) -> Result<PortPermit<P, T>, PortReserveError> {
        self.try_reserve_many(1).map(|permits| permits.reserved.unwrap())
    }

    #[inline]
    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn try_reserve_many(self: &Arc<Self>, max: usize) -> Result<PortPermits<P, T>, PortReserveError> {
        if max == 0 {
            return Ok(PortPermits { reserved: None });
        }
        let chunks = self.chunks.read();
        if self.closed.load(Ordering::Acquire) {
            return Err(PortReserveError::Closed);
        }
        let count = chunks.len();
        let start = self.reserve_hint.fetch_add(1, Ordering::Relaxed);
        for offset in 0..count {
            let chunk = &chunks[(start + offset) % count];
            if let Ok(available) = chunk.available.try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n != 0).then_some(n.saturating_sub(max))
            }) {
                return Ok(PortPermits {
                    reserved: Some(PortPermit {
                        port: self.clone(),
                        chunk: chunk.clone(),
                        credits: available.min(max),
                    }),
                });
            }
        }
        Err(PortReserveError::Full)
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn try_grow(&self, additional_capacity: usize) -> Result<usize, PortResizeError> {
        if additional_capacity == 0 {
            return Ok(self.capacity());
        }
        let mut chunks = self.chunks.write();
        if self.closed.load(Ordering::Acquire) {
            return Err(PortResizeError::Closed);
        }
        let current = self.capacity.load(Ordering::Acquire);
        let count = additional_capacity.div_ceil(self.chunk_capacity);
        let additional_capacity = count.checked_mul(self.chunk_capacity)
            .ok_or(PortResizeError::CapacityOverflow)?;
        let new_capacity = current
            .checked_add(additional_capacity)
            .ok_or(PortResizeError::CapacityOverflow)?;
        let mut remaining = additional_capacity;
        chunks
            .try_reserve(additional_capacity.div_ceil(self.chunk_capacity))
            .map_err(|_| PortResizeError::AllocationFailed)?;
        let old_len = chunks.len();
        while remaining != 0 {
            let size = remaining.min(self.chunk_capacity);
            match PortChunk::try_new(size) {
                Ok(chunk) => chunks.push(chunk),
                Err(error) => {
                    chunks.truncate(old_len);
                    return Err(error);
                }
            }
            remaining -= size;
        }
        self.capacity.store(new_capacity, Ordering::Release);
        Ok(new_capacity)
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn try_shrink_to(&self, target_capacity: usize) -> Result<usize, PortResizeError> {
        let mut chunks = self.chunks.write();
        let current = self.capacity.load(Ordering::Acquire);
        if target_capacity == 0 || target_capacity > current {
            return Err(PortResizeError::InvalidTarget);
        }
        if target_capacity == current {
            return Ok(current);
        }

        let target_count = target_capacity.div_ceil(self.chunk_capacity);
        let target_capacity = target_count.checked_mul(self.chunk_capacity)
            .ok_or(PortResizeError::CapacityOverflow)?;
        let required = chunks.len() - target_count;
        if chunks.iter().filter(|chunk| chunk.is_idle()).take(required).count() < required {
            return Err(PortResizeError::InUse);
        }
        let mut remaining = required;
        chunks.retain(|chunk| {
            if remaining != 0 && chunk.is_idle() {
                remaining -= 1;
                false
            } else {
                true
            }
        });
        self.capacity.store(target_capacity, Ordering::Release);
        Ok(target_capacity)
    }

    #[cold]
    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn contains_key(&self, key: u64) -> bool {
        let chunks = self.chunks.write();
        chunks.iter().any(|chunk| {
            chunk.queue.published_cells().any(|cell| {
                cell.with(|ptr| unsafe { (*ptr).assume_init_ref().key == key })
            })
        })
    }

    #[inline]
    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn try_recv(&self) -> Result<TaskCompletion<T>, TryRecvError> {
        self.try_recv_from(&mut None)
    }

    #[inline]
    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn try_recv_from(&self, next: &mut Option<usize>) -> Result<TaskCompletion<T>, TryRecvError> {
        let chunks = self.chunks.read();
        let count = chunks.len();
        let start = next.take().unwrap_or_else(|| self.recv_hint.fetch_add(1, Ordering::Relaxed));
        for offset in 0..count {
            let index = start.wrapping_add(offset) % count;
            let chunk = &chunks[index];
            loop {
                match chunk.queue.try_pop_wait_free() {
                    Ok(value) => {
                        let returned = chunk.available.fetch_add(1, Ordering::Release) + 1;
                        *next = Some(index + usize::from(returned == chunk.capacity));
                        if returned == chunk.capacity && self.closed.load(Ordering::Acquire) {
                            drop(chunks);
                            self.wake_all();
                        }
                        return Ok(value);
                    }
                    Err(BoundedMpmcPopError::Empty) => break,
                    Err(BoundedMpmcPopError::Contended) => hint::spin_loop(),
                }
            }
        }
        if self.closed.load(Ordering::Acquire) && chunks.iter().all(|chunk| chunk.is_idle()) {
            Err(TryRecvError::Disconnected)
        } else {
            Err(TryRecvError::Empty)
        }
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn recv_until(&self, stop: impl Fn() -> bool) -> Result<TaskCompletion<T>, RecvError> {
        loop {
            if stop() {
                return Err(RecvError);
            }
            match self.try_recv() {
                Ok(value) => return Ok(value),
                Err(TryRecvError::Disconnected) => return Err(RecvError),
                Err(TryRecvError::Empty) => {}
            }
            match self.waiters.enqueue_current() {
                Ok(SlotWaitQueueEnqueue::Queued) => {}
                Ok(SlotWaitQueueEnqueue::Woken) | Err(SlotWaitQueueError::AlreadyQueued) => {
                    continue
                }
                Err(SlotWaitQueueError::NoCurrentTask) => {
                    P::spin_loop();
                    continue;
                }
                Err(SlotWaitQueueError::AllocationFailed) => {
                    P::spin_loop();
                    continue;
                }
            }
            fence(Ordering::SeqCst);
            if stop() {
                self.waiters.clear_current_if_queued();
                return Err(RecvError);
            }
            match self.try_recv() {
                Ok(value) => {
                    self.waiters.clear_current_if_queued();
                    return Ok(value);
                }
                Err(TryRecvError::Disconnected) => {
                    self.waiters.clear_current_if_queued();
                    return Err(RecvError);
                }
                Err(TryRecvError::Empty) => {}
            }
            if self.waiters.is_current_enqueued() {
                P::park_current();
                self.waiters.clear_current_if_queued();
            }
        }
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub async fn recv_async(&self) -> Result<TaskCompletion<T>, RecvError> {
        let mut waiter = pin!(self.async_waiters.registration());
        poll_fn(|cx| {
            waiter.as_mut().poll_until(cx, || match self.try_recv() {
                Ok(value) => Some(Ok(value)),
                Err(TryRecvError::Disconnected) => Some(Err(RecvError)),
                Err(TryRecvError::Empty) => None,
            })
        }).await
    }

    pub fn capacity(&self) -> usize {
        self.capacity.load(Ordering::Acquire)
    }

    pub fn outstanding(&self) -> usize {
        self.chunks
            .read()
            .iter()
            .map(|chunk| chunk.capacity - chunk.available.load(Ordering::Acquire))
            .sum()
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn close(&self) {
        let chunks = self.chunks.write();
        self.closed.store(true, Ordering::SeqCst);
        drop(chunks);
        self.wake_all();
    }
}

impl<P: Platform, T> CompletionPort<P, T> {
    fn wake_all(&self) {
        fence(Ordering::SeqCst);
        self.waiters.wake_all();
        self.async_waiters.notify_all();
    }
}

impl<P: Platform, T: Send + 'static> CompletionPermit<T> for PortPermit<P, T> {
    #[cfg_attr(irq_check, irq::forbidden)]
    fn complete(mut self, mut completion: TaskCompletion<T>) {
        loop {
            match self.chunk.queue.try_push_wait_free(completion) {
                Ok(()) => break,
                Err(BoundedMpmcPushError::Contended(value) | BoundedMpmcPushError::Full(value)) => {
                    completion = value;
                    hint::spin_loop();
                }
            }
        }
        self.credits = 0;
        fence(Ordering::SeqCst);
        self.port.async_waiters.notify_all();
        if !self.port.waiters.is_empty() {
            self.port.waiters.wake_one();
        }
    }
}

impl<P: Platform, T> Drop for PortPermit<P, T> {
    fn drop(&mut self) {
        if self.credits != 0 {
            self.chunk.available.fetch_add(self.credits, Ordering::SeqCst);
            if self.port.closed.load(Ordering::SeqCst) {
                self.port.wake_all();
            }
        }
    }
}

unsafe impl<P: Platform, T: Send> Send for CompletionPort<P, T> {}
unsafe impl<P: Platform, T: Send> Sync for CompletionPort<P, T> {}
