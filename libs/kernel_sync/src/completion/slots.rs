use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::mem::replace;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};
use spin::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionError {
    Canceled,
}

enum Phase<T> {
    Free,
    Waiting(Option<Waker>),
    Ready(Result<T, CompletionError>),
    Abandoned,
}

struct State<T> {
    generation: u64,
    phase: Phase<T>,
}

struct Slot<T> {
    state: Mutex<State<T>>,
    ready: AtomicBool,
}

pub struct CompletionTable<T> {
    slots: Vec<Slot<T>>,
    free: Mutex<Vec<usize>>,
}

#[repr(C)]
pub struct CompletionHandle<T> {
    table: Option<Arc<CompletionTable<T>>>,
    index: usize,
    generation: u64,
}

pub struct CompletionToken<'a, T> {
    table: &'a CompletionTable<T>,
    index: usize,
    generation: u64,
    active: bool,
}

impl<T> CompletionTable<T> {
    pub fn new(capacity: usize) -> Option<Arc<Self>> {
        if capacity == 0 { return None; }
        let mut slots = Vec::new();
        let mut free = Vec::new();
        slots.try_reserve_exact(capacity).ok()?;
        free.try_reserve_exact(capacity).ok()?;
        slots.resize_with(capacity, || Slot {
            state: Mutex::new(State { generation: 0, phase: Phase::Free }),
            ready: AtomicBool::new(false),
        });
        free.extend((0..capacity).rev());
        Some(Arc::new(Self { slots, free: Mutex::new(free) }))
    }

    pub fn alloc(self: &Arc<Self>) -> Option<(CompletionToken<'_, T>, CompletionHandle<T>)> {
        let index = self.free.lock().pop()?;
        let slot = &self.slots[index];
        let mut state = slot.state.lock();
        debug_assert!(matches!(state.phase, Phase::Free));
        state.generation = state.generation.wrapping_add(1);
        let generation = state.generation;
        state.phase = Phase::Waiting(None);
        slot.ready.store(false, Ordering::Release);
        Some((
            CompletionToken { table: self, index, generation, active: true },
            CompletionHandle { table: Some(self.clone()), index, generation },
        ))
    }

    fn finish(&self, index: usize, generation: u64, result: Result<T, CompletionError>) {
        let slot = &self.slots[index];
        let mut state = slot.state.lock();
        if state.generation != generation { return; }
        match &mut state.phase {
            Phase::Waiting(waker) => {
                let wake = waker.take();
                state.phase = Phase::Ready(result);
                slot.ready.store(true, Ordering::Release);
                drop(state);
                if let Some(waker) = wake { waker.wake(); }
            }
            Phase::Abandoned => {
                state.phase = Phase::Free;
                drop(state);
                self.free.lock().push(index);
            }
            _ => {}
        }
    }
}

impl<T> CompletionHandle<T> {
    pub fn complete(mut self, value: T) {
        if let Some(table) = self.table.take() {
            table.finish(self.index, self.generation, Ok(value));
        }
    }

    pub fn is_abandoned(&self) -> bool {
        let Some(table) = &self.table else { return true; };
        let state = table.slots[self.index].state.lock();
        state.generation != self.generation || matches!(state.phase, Phase::Abandoned)
    }
}

impl<T> Drop for CompletionHandle<T> {
    fn drop(&mut self) {
        if let Some(table) = self.table.take() {
            table.finish(self.index, self.generation, Err(CompletionError::Canceled));
        }
    }
}

impl<T> CompletionToken<'_, T> {
    pub fn is_ready(&self) -> bool {
        !self.active || self.table.slots[self.index].ready.load(Ordering::Acquire)
    }
}

impl<T> Future for CompletionToken<'_, T> {
    type Output = Result<T, CompletionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let token = self.get_mut();
        if !token.active { return Poll::Ready(Err(CompletionError::Canceled)); }
        let mut state = token.table.slots[token.index].state.lock();
        if state.generation != token.generation {
            return Poll::Ready(Err(CompletionError::Canceled));
        }
        if let Phase::Waiting(waker) = &mut state.phase {
            if waker.as_ref().is_none_or(|old| !old.will_wake(cx.waker())) {
                let old = waker.replace(cx.waker().clone());
                drop(state);
                drop(old);
            }
            return Poll::Pending;
        }
        let Phase::Ready(result) = replace(&mut state.phase, Phase::Free) else { unreachable!() };
        drop(state);
        token.active = false;
        token.table.free.lock().push(token.index);
        Poll::Ready(result)
    }
}

impl<T> Drop for CompletionToken<'_, T> {
    fn drop(&mut self) {
        if !self.active { return; }
        let mut state = self.table.slots[self.index].state.lock();
        if state.generation != self.generation { return; }
        let old = replace(&mut state.phase, Phase::Abandoned);
        if matches!(old, Phase::Ready(_)) {
            state.phase = Phase::Free;
            drop(state);
            self.table.free.lock().push(self.index);
        } else {
            drop(state);
        }
        drop(old);
    }
}
