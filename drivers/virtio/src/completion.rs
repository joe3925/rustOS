use crate::dev_ext::QueueState;
use crate::drain_queue_completions;
use core::hint::spin_loop;
use core::future::Future;
use core::hint::{cold_path, unlikely};
use core::pin::Pin;
use core::ptr::eq;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use core::task::{Context, Poll, Waker};
use spin::Mutex;

pub const MAX_COMPLETION_SLOTS: usize = 1024;

const INVALID_INDEX: u16 = u16::MAX;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Phase { Free, Allocated, Waiting, Complete, Canceled, Abandoned }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionError {
    Canceled,
}

struct CompletionHeadSlot {
    cell: AtomicU16,
}

impl CompletionHeadSlot {
    pub const fn new() -> Self {
        Self {
            cell: AtomicU16::new(INVALID_INDEX),
        }
    }

    fn put(&self, cell_idx: u16) {
        if unlikely(
            self.cell
                .compare_exchange(INVALID_INDEX, cell_idx, Ordering::Release, Ordering::Relaxed)
                .is_err(),
        ) {
            cold_path();
            panic!("virtio: completion head slot already occupied");
        }
    }

    fn take(&self) -> Option<u16> {
        let cell_idx = self.cell.swap(INVALID_INDEX, Ordering::AcqRel);
        (cell_idx != INVALID_INDEX).then_some(cell_idx)
    }
}

struct CompletionCellState {
    generation: u32,
    phase: Phase,
    status: u8,
    waker: Option<Waker>,
}

impl CompletionCellState {
    pub const fn new() -> Self {
        Self {
            generation: 0,
            phase: Phase::Free,
            status: 0xFF,
            waker: None,
        }
    }
}

struct CompletionCell {
    state: Mutex<CompletionCellState>,
    next_free: AtomicU16,
    ready: AtomicBool,
}

impl CompletionCell {
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(CompletionCellState::new()),
            next_free: AtomicU16::new(INVALID_INDEX),
            ready: AtomicBool::new(false),
        }
    }

    fn prepare_allocated(&self) -> u32 {
        let mut state = self.state.lock();
        if unlikely(state.phase != Phase::Free) {
            cold_path();
            panic!("virtio: allocated completion cell was not free");
        }

        state.generation = state.generation.wrapping_add(1).max(1);
        state.phase = Phase::Allocated;
        state.status = 0xFF;
        state.waker = None;
        self.ready.store(false, Ordering::Release);
        state.generation
    }
}

struct CompletionFreeList {
    head: u16,
    count: u16,
}

pub struct CompletionTable {
    heads: [CompletionHeadSlot; MAX_COMPLETION_SLOTS],
    cells: [CompletionCell; MAX_COMPLETION_SLOTS],
    free: Mutex<CompletionFreeList>,
    len: usize,
}

unsafe impl Send for CompletionTable {}
unsafe impl Sync for CompletionTable {}

impl CompletionTable {
    pub fn new(len: usize) -> Option<Self> {
        if unlikely(len == 0 || len > MAX_COMPLETION_SLOTS) {
            cold_path();
            return None;
        }

        let table = Self {
            heads: [const { CompletionHeadSlot::new() }; MAX_COMPLETION_SLOTS],
            cells: [const { CompletionCell::new() }; MAX_COMPLETION_SLOTS],
            free: Mutex::new(CompletionFreeList {
                head: 0,
                count: len as u16,
            }),
            len,
        };

        for idx in 0..len {
            let next = if idx + 1 < len {
                (idx + 1) as u16
            } else {
                INVALID_INDEX
            };
            table.cells[idx].next_free.store(next, Ordering::Relaxed);
        }

        Some(table)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn alloc<'a>(&'a self, queue: &'a QueueState) -> Option<CompletionToken<'a>> {
        let cell_idx = {
            let mut free = self.free.lock();
            if unlikely(free.head == INVALID_INDEX) {
                cold_path();
                return None;
            }

            let idx = free.head;
            free.head = self.cells[idx as usize].next_free.load(Ordering::Relaxed);
            free.count = free.count.saturating_sub(1);
            idx
        };

        let generation = self.cells[cell_idx as usize].prepare_allocated();
        Some(CompletionToken {
            queue,
            table: self,
            cell_idx,
            generation,
            active: true,
        })
    }

    pub fn attach(&self, head: u16, token: &CompletionToken<'_>) {
        if unlikely(!eq(token.table, self)) {
            cold_path();
            panic!("virtio: completion token attached to the wrong table");
        }
        if unlikely(head as usize >= self.len) {
            cold_path();
            panic!("virtio: completion head index outside table");
        }

        {
            let mut state = self.cells[token.cell_idx as usize].state.lock();
            if unlikely(state.generation != token.generation || state.phase != Phase::Allocated) {
                cold_path();
                panic!("virtio: completion token was not attachable");
            }
            state.phase = Phase::Waiting;
        }

        self.heads[head as usize].put(token.cell_idx);
    }

    pub fn complete_head(&self, head: u16, status: u8) -> bool {
        if unlikely(head as usize >= self.len) {
            cold_path();
            return false;
        }

        let Some(cell_idx) = self.heads[head as usize].take() else {
            cold_path();
            return false;
        };

        self.finish_cell(cell_idx, Ok(status));
        true
    }

    pub fn cancel_all(&self) {
        for head in 0..self.len {
            if let Some(cell_idx) = self.heads[head].take() {
                self.finish_cell(cell_idx, Err(CompletionError::Canceled));
            }
        }
    }

    fn finish_cell(&self, cell_idx: u16, result: Result<u8, CompletionError>) {
        let mut wake = None;
        let mut should_free = false;
        {
            let cell = &self.cells[cell_idx as usize];
            let mut state = cell.state.lock();
            match state.phase {
                Phase::Waiting => {
                    match result {
                        Ok(status) => { state.status = status; state.phase = Phase::Complete; }
                        Err(_) => state.phase = Phase::Canceled,
                    }
                    cell.ready.store(true, Ordering::Release);
                    wake = state.waker.take();
                }
                Phase::Abandoned => {
                    state.status = 0xFF;
                    state.phase = Phase::Free;
                    state.waker = None;
                    should_free = true;
                }
                _ if result.is_ok() => panic!("virtio: completion cell finished in invalid state"),
                _ => {}
            }
        }
        if should_free { self.push_free(cell_idx); }
        if let Some(waker) = wake { waker.wake(); }
    }

    fn poll_token(
        &self,
        cell_idx: u16,
        generation: u32,
        cx: &Context<'_>,
    ) -> Poll<Result<u8, CompletionError>> {
        let mut ready = None;

        {
            let cell = &self.cells[cell_idx as usize];
            let mut state = cell.state.lock();
            if unlikely(state.generation != generation) {
                cold_path();
                return Poll::Ready(Err(CompletionError::Canceled));
            }

            match state.phase {
                Phase::Complete | Phase::Canceled => {
                    ready = Some(if state.phase == Phase::Complete { Ok(state.status) } else { Err(CompletionError::Canceled) });
                    state.status = 0xFF;
                    state.phase = Phase::Free;
                    state.waker = None;
                }
                Phase::Waiting => {
                    let replace = match state.waker.as_ref() {
                        Some(existing) => !existing.will_wake(cx.waker()),
                        None => true,
                    };
                    if replace {
                        state.waker = Some(cx.waker().clone());
                    }
                }
                Phase::Allocated => {}
                _ => {
                    cold_path();
                    return Poll::Ready(Err(CompletionError::Canceled));
                }
            }
        }

        if let Some(result) = ready {
            self.push_free(cell_idx);
            Poll::Ready(result)
        } else {
            Poll::Pending
        }
    }

    fn drop_token(&self, cell_idx: u16, generation: u32) {
        let mut should_free = false;

        {
            let cell = &self.cells[cell_idx as usize];
            let mut state = cell.state.lock();
            if unlikely(state.generation != generation) {
                cold_path();
                return;
            }

            match state.phase {
                Phase::Allocated | Phase::Complete | Phase::Canceled => {
                    state.status = 0xFF;
                    state.phase = Phase::Free;
                    state.waker = None;
                    should_free = true;
                }
                Phase::Waiting => {
                    state.phase = Phase::Abandoned;
                    state.waker = None;
                }
                _ => {}
            }
        }

        if unlikely(should_free) {
            self.push_free(cell_idx);
        }
    }

    fn push_free(&self, cell_idx: u16) {
        let mut free = self.free.lock();
        self.cells[cell_idx as usize]
            .next_free
            .store(free.head, Ordering::Relaxed);
        free.head = cell_idx;
        free.count = free.count.saturating_add(1);
        if unlikely(free.count as usize > self.len) {
            cold_path();
            panic!("virtio: completion cell double-free");
        }
    }
}

pub struct CompletionToken<'a> {
    queue: &'a QueueState,
    table: &'a CompletionTable,
    cell_idx: u16,
    generation: u32,
    active: bool,
}

impl CompletionToken<'_> {
    pub fn is_ready(&self) -> bool {
        !self.active || self.table.cells[self.cell_idx as usize].ready.load(Ordering::Acquire)
    }
}

impl Future for CompletionToken<'_> {
    type Output = Result<u8, CompletionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if unlikely(!self.active) {
            cold_path();
            return Poll::Ready(Err(CompletionError::Canceled));
        }

        match self.table.poll_token(self.cell_idx, self.generation, cx) {
            Poll::Ready(result) => {
                self.active = false;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for CompletionToken<'_> {
    fn drop(&mut self) {
        if unlikely(self.active) {
            cold_path();
            loop {
                let waiting = {
                    let state = self.table.cells[self.cell_idx as usize].state.lock();
                    state.generation == self.generation && state.phase == Phase::Waiting
                };
                if !waiting { break; }
                drain_queue_completions(self.queue);
                spin_loop();
            }
            self.table.drop_token(self.cell_idx, self.generation);
            self.active = false;
        }
    }
}
