use alloc::sync::Arc;
use alloc::vec::Vec;
use core::hint;
use crate::channels::mpmc::{RecvError, TryRecvError};
use crate::completion::{CompletionPermit, TaskCompletion};
use crate::platform::contract::Platform;
use crate::queues::bounded_mpmc::{BoundedMpmcPopError, BoundedMpmcPushError, MpmcRing};
use crate::queues::slot_wait_queue::{
    SlotWaitQueue, SlotWaitQueueEnqueue, SlotWaitQueueError,
};
use crate::sync::RwLock;
use crate::sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence};

struct PortChunk<T> {
    queue: MpmcRing<TaskCompletion<T>>,
    available: AtomicUsize,
    capacity: usize,
}

impl<T> PortChunk<T> {
    fn try_new(capacity: usize) -> Result<Self, PortResizeError> {
        Ok(Self {
            queue: MpmcRing::try_new(capacity).map_err(|_| PortResizeError::AllocationFailed)?,
            available: AtomicUsize::new(capacity),
            capacity,
        })
    }

    fn try_reserve(&self) -> bool {
        self.available
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
    }

    fn is_idle(&self) -> bool {
        self.available.load(Ordering::Acquire) == self.capacity && self.queue.is_empty()
    }
}

pub struct CompletionPort<P: Platform, T> {
    chunks: RwLock<Vec<Arc<PortChunk<T>>>>,
    waiters: SlotWaitQueue<P>,
    chunk_capacity: usize,
    capacity: AtomicUsize,
    reserve_hint: AtomicUsize,
    recv_hint: AtomicUsize,
    closed: AtomicBool,
}

pub struct PortPermit<P: Platform, T> {
    port: Arc<CompletionPort<P, T>>,
    chunk: Arc<PortChunk<T>>,
    consumed: bool,
}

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
        assert!(initial_capacity > 0);
        assert!(chunk_capacity > 0);
        assert!(chunk_capacity <= isize::MAX as usize);
        let mut chunks = Vec::new();
        let mut remaining = initial_capacity;
        while remaining != 0 {
            let size = remaining.min(chunk_capacity);
            chunks.push(Arc::new(PortChunk::try_new(size).expect("port allocation failed")));
            remaining -= size;
        }
        Arc::new(Self {
            chunks: RwLock::new(chunks),
            waiters: SlotWaitQueue::new_chunked(chunk_capacity, chunk_capacity),
            chunk_capacity,
            capacity: AtomicUsize::new(initial_capacity),
            reserve_hint: AtomicUsize::new(0),
            recv_hint: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        })
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn try_reserve(self: &Arc<Self>) -> Result<PortPermit<P, T>, PortReserveError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PortReserveError::Closed);
        }
        let chunks = self.chunks.read();
        let count = chunks.len();
        let start = self.reserve_hint.fetch_add(1, Ordering::Relaxed);
        for offset in 0..count {
            let chunk = &chunks[(start + offset) % count];
            if chunk.try_reserve() {
                return Ok(PortPermit {
                    port: self.clone(),
                    chunk: chunk.clone(),
                    consumed: false,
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
        if self.closed.load(Ordering::Acquire) {
            return Err(PortResizeError::Closed);
        }
        let mut chunks = self.chunks.write();
        let current = self.capacity.load(Ordering::Acquire);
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
            let chunk = PortChunk::try_new(size).and_then(|chunk| {
                Arc::try_new(chunk).map_err(|_| PortResizeError::AllocationFailed)
            });
            match chunk {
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

    /// Shrinks to `target_capacity` only when whole idle chunks reach that
    /// target exactly. Failure leaves the port unchanged.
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

        let required = current - target_capacity;
        if let Some(index) = chunks.iter().position(|chunk| chunk.capacity == required && chunk.is_idle()) {
            chunks.remove(index);
            self.capacity.store(target_capacity, Ordering::Release);
            return Ok(target_capacity);
        }
        let mut idle = Vec::new();
        idle.try_reserve_exact(chunks.len())
            .map_err(|_| PortResizeError::AllocationFailed)?;
        for (index, chunk) in chunks.iter().enumerate() {
            if chunk.is_idle() {
                idle.push((index, chunk.capacity));
            }
        }
        let (idle_capacity, scale) = idle
            .iter()
            .fold((0, 0), |(total, mut divisor), &(_, mut size)| {
                let total = total + size;
                while size != 0 {
                    (divisor, size) = (size, divisor % size);
                }
                (total, divisor)
            });
        if idle_capacity < required {
            return Err(PortResizeError::InUse);
        }
        if required % scale != 0 {
            return Err(PortResizeError::InvalidTarget);
        }

        let required = required / scale;
        let mut predecessors = Vec::new();
        predecessors
            .try_reserve_exact(required + 1)
            .map_err(|_| PortResizeError::AllocationFailed)?;
        predecessors.resize(required + 1, usize::MAX);
        predecessors[0] = chunks.len();
        for &(index, capacity) in &idle {
            let size = capacity / scale;
            if size > required {
                continue;
            }
            for sum in (size..=required).rev() {
                if predecessors[sum] == usize::MAX
                    && predecessors[sum - size] != usize::MAX
                {
                    predecessors[sum] = index;
                }
            }
            if predecessors[required] != usize::MAX {
                break;
            }
        }
        if predecessors[required] == usize::MAX {
            return Err(PortResizeError::InvalidTarget);
        }

        let mut remaining = required;
        while remaining != 0 {
            let index = predecessors[remaining];
            remaining -= chunks[index].capacity / scale;
            chunks.remove(index);
        }
        self.capacity.store(target_capacity, Ordering::Release);
        Ok(target_capacity)
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn try_recv(&self) -> Result<TaskCompletion<T>, TryRecvError> {
        let chunks = self.chunks.read();
        let count = chunks.len();
        let start = self.recv_hint.fetch_add(1, Ordering::Relaxed);
        for offset in 0..count {
            let chunk = &chunks[(start + offset) % count];
            loop {
                match chunk.queue.try_pop_wait_free() {
                    Ok(value) => {
                        chunk.available.fetch_add(1, Ordering::Release);
                        return Ok(value);
                    }
                    Err(BoundedMpmcPopError::Empty) => break,
                    Err(BoundedMpmcPopError::Contended) => hint::spin_loop(),
                }
            }
        }
        if self.closed.load(Ordering::Acquire) {
            Err(TryRecvError::Disconnected)
        } else {
            Err(TryRecvError::Empty)
        }
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn recv(&self) -> Result<TaskCompletion<T>, RecvError> {
        loop {
            if let Ok(value) = self.try_recv() {
                return Ok(value);
            }
            if self.closed.load(Ordering::Acquire) {
                return Err(RecvError);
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
        self.closed.store(true, Ordering::Release);
        self.waiters.wake_all();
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
        self.consumed = true;
        fence(Ordering::SeqCst);
        if !self.port.waiters.is_empty() {
            self.port.waiters.wake_one();
        }
    }
}

impl<P: Platform, T> Drop for PortPermit<P, T> {
    fn drop(&mut self) {
        if !self.consumed {
            self.chunk.available.fetch_add(1, Ordering::Release);
        }
    }
}

unsafe impl<P: Platform, T: Send> Send for CompletionPort<P, T> {}
unsafe impl<P: Platform, T: Send> Sync for CompletionPort<P, T> {}
