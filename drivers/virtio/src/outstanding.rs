use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::time::Duration;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::ptr::{drop_in_place, eq};
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use kernel_api::completion::CompletionToken;
use crate::dev_ext::{DevExtInner, QueueState};
use crate::{drain_queue_completions, quiesce};
use kernel_api::runtime::KernelStopwatch;
use kernel_api::kernel_types::dma::{IoBuffer, IoBufferAccess};

pub(crate) const VIRTIO_QUEUE_BATCH_LIMIT: usize = 64;

const SLOT_FREE: u8 = 0;
const SLOT_RESERVED: u8 = 1;
const SLOT_INITIALIZED: u8 = 2;
const SLOT_RETAINED: u8 = 3;

pub(crate) struct PendingBlockOp<'data, D>
where
    D: IoBufferAccess,
{
    pub(crate) sector: u64,
    pub(crate) len: usize,
    pub(crate) mapped_buffer: IoBuffer<'data, 'data, D>,
}

pub(crate) struct SubmittedCompletion<'completion> {
    pub(crate) queue: &'completion QueueState,
    pub(crate) completion: CompletionToken<'completion, u8>,
    pub(crate) byte_len: usize,
}

pub(crate) unsafe trait SlotPayload {
    type Value<'data>: Send;
}

pub(crate) struct Pending<D>(PhantomData<D>);
pub(crate) struct Submitted;

unsafe impl<D: IoBufferAccess + 'static> SlotPayload for Pending<D> {
    type Value<'data> = PendingBlockOp<'data, D>;
}

unsafe impl SlotPayload for Submitted {
    type Value<'data> = SubmittedCompletion<'data>;
}

struct Slot<P: SlotPayload> {
    state: AtomicU8,
    storage: UnsafeCell<MaybeUninit<P::Value<'static>>>,
}

unsafe impl<P: SlotPayload> Sync for Slot<P> {}

pub(crate) struct SlotPool<P: SlotPayload> {
    slots: Box<[Slot<P>]>,
    cursor: AtomicUsize,
}

pub(crate) struct SlotLease<'pool, 'data, P: SlotPayload> {
    pool: &'pool SlotPool<P>,
    index: usize,
    initialized: bool,
    active: bool,
    _data: PhantomData<P::Value<'data>>,
}

pub(crate) struct SlotBatch<'pool, 'data, P: SlotPayload> {
    pool: &'pool SlotPool<P>,
    indices: [u16; VIRTIO_QUEUE_BATCH_LIMIT],
    len: u8,
    _data: PhantomData<P::Value<'data>>,
}

impl<P: SlotPayload> SlotPool<P> {
    pub(crate) fn new(capacity: usize) -> Option<Self> {
        if capacity > u16::MAX as usize { return None; }
        let mut slots = Vec::new();
        slots.try_reserve_exact(capacity).ok()?;

        for _ in 0..capacity {
            slots.push(Slot {
                state: AtomicU8::new(SLOT_FREE),
                storage: UnsafeCell::new(MaybeUninit::uninit()),
            });
        }

        Some(Self {
            slots: slots.into_boxed_slice(),
            cursor: AtomicUsize::new(0),
        })
    }

    pub(crate) fn alloc<'pool, 'data>(&'pool self) -> Option<SlotLease<'pool, 'data, P>> {
        let capacity = self.slots.len();
        if capacity == 0 {
            return None;
        }

        let cursor = self.cursor.fetch_add(1, Ordering::Relaxed);
        let mut index = if capacity.is_power_of_two() {
            cursor & (capacity - 1)
        } else {
            cursor % capacity
        };
        for _ in 0..capacity {
            let slot = &self.slots[index];

            if slot
                .state
                .compare_exchange(
                    SLOT_FREE,
                    SLOT_RESERVED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return Some(SlotLease {
                    pool: self,
                    index,
                    initialized: false,
                    active: true,
                    _data: PhantomData,
                });
            }
            index += 1;
            if index == capacity {
                index = 0;
            }
        }

        None
    }

    #[inline]
    fn ptr<'data>(&self, index: usize) -> *mut P::Value<'data> {
        self.slots[index].storage.get().cast()
    }

    unsafe fn drop_initialized(&self, index: usize) {
        unsafe { drop_in_place(self.ptr(index)) };
        self.release(index);
    }

    #[inline]
    fn release(&self, index: usize) {
        self.slots[index].state.store(SLOT_FREE, Ordering::Release);
    }
}

impl<'pool, 'data, P: SlotPayload> SlotLease<'pool, 'data, P> {
    pub(crate) fn write(&mut self, op: P::Value<'data>) {
        assert!(self.active);
        assert!(!self.initialized);

        unsafe {
            self.pool.ptr(self.index).write(op);
        }
        self.initialized = true;
        self.pool.slots[self.index]
            .state
            .store(SLOT_INITIALIZED, Ordering::Release);
    }

}

impl<'pool, 'data, P: SlotPayload> Drop for SlotLease<'pool, 'data, P> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }

        if self.initialized {
            unsafe {
                self.pool.drop_initialized(self.index);
            }
        } else {
            self.pool.release(self.index);
        }
    }
}

impl<'pool, 'data, P: SlotPayload> SlotBatch<'pool, 'data, P> {
    pub(crate) fn new(pool: &'pool SlotPool<P>) -> Self {
        Self {
            pool,
            indices: [u16::MAX; VIRTIO_QUEUE_BATCH_LIMIT],
            len: 0,
            _data: PhantomData,
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub(crate) fn is_full(&self) -> bool {
        self.len as usize == VIRTIO_QUEUE_BATCH_LIMIT
    }

    pub(crate) fn push(&mut self, mut lease: SlotLease<'pool, 'data, P>) {
        assert!(eq(self.pool, lease.pool));
        assert!(!self.is_full());
        assert!(lease.active && lease.initialized);
        lease.active = false;
        let index = lease.index;
        self.indices[self.len as usize] =
            u16::try_from(index).expect("virtio pending-op pool exceeds u16 index capacity");
        self.len += 1;
    }

    #[inline]
    pub(crate) fn get(&self, index: usize) -> &P::Value<'data> {
        assert!(index < self.len as usize);
        unsafe { &*self.pool.ptr(self.indices[index] as usize) }
    }

    pub(crate) fn pop(&mut self) -> Option<P::Value<'data>> {
        self.len = self.len.checked_sub(1)?;
        let index = self.indices[self.len as usize] as usize;
        self.indices[self.len as usize] = u16::MAX;
        let value = unsafe { self.pool.ptr(index).read() };
        self.pool.release(index);
        Some(value)
    }

    pub(crate) fn clear(&mut self) {
        while self.len != 0 {
            self.len -= 1;
            let index = self.indices[self.len as usize] as usize;
            self.indices[self.len as usize] = u16::MAX;
            unsafe {
                self.pool.drop_initialized(index);
            }
        }
    }
}

pub(crate) struct InFlight<'io, 'pool, 'data, D: IoBufferAccess + 'static> {
    pub(crate) inner: &'io DevExtInner,
    pub(crate) ops: &'io mut SlotBatch<'pool, 'data, Pending<D>>,
    pub(crate) completions: SlotBatch<'io, 'io, Submitted>,
    pub(crate) current: Option<SubmittedCompletion<'io>>,
}

impl<D: IoBufferAccess + 'static> Drop for InFlight<'_, '_, '_, D> {
    fn drop(&mut self) {
        if self.current.is_none() && self.completions.is_empty() { return; }
        let timer = KernelStopwatch::start();
        'drain: loop {
            let Some(submitted) = self.current.take().or_else(|| self.completions.pop()) else { return; };
            let queue = submitted.queue;
            while !submitted.completion.is_ready() {
                if queue.closed.load(Ordering::Acquire) || timer.elapsed() >= Duration::from_secs(2) {
                    if quiesce(self.inner, false).is_ok() { return; }
                    break 'drain;
                }
                drain_queue_completions(queue);
                spin_loop();
            }
        }
        while self.ops.len != 0 {
            self.ops.len -= 1;
            let index = self.ops.indices[self.ops.len as usize] as usize;
            let slot = &self.ops.pool.slots[index];
            let op = unsafe { self.ops.pool.ptr(index).read() };
            let mapped_buffer = match op.mapped_buffer.try_into_owned() {
                Ok(buffer) => buffer,
                Err(_borrowed) => panic!("virtio-blk: DMA still active on a borrowed request after reset timeout"),
            };
            if let Some(storage) = mapped_buffer.dma_buffer_view().ok().and_then(|view| view.storage()) {
                storage.quarantine();
            }
            unsafe {
                (*slot.storage.get()).write(PendingBlockOp {
                    sector: op.sector, len: op.len, mapped_buffer,
                });
            }
            slot.state.store(SLOT_RETAINED, Ordering::Release);
        }
    }
}

impl<P: SlotPayload> Drop for SlotPool<P> {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            if *slot.state.get_mut() == SLOT_RETAINED {
                unsafe { slot.storage.get_mut().assume_init_drop() };
            }
        }
    }
}

impl<'pool, 'data, P: SlotPayload> Drop for SlotBatch<'pool, 'data, P> {
    fn drop(&mut self) {
        self.clear();
    }
}
