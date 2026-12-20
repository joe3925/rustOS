use super::request::{IO_STATUS_CANCELLED, IoRequestOutput};
use crate::executable::program::HandleEntry;
use crate::memory::paging::layout::{align_up_to_base_page, base_page_size};
use crate::memory::paging::map::{allocate_auto_kernel_mapping, kernel_virt_to_phys};
use crate::memory::user_pins::{UserMemoryPins, UserView};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};
use core::future::{Future, poll_fn};
use core::mem::size_of;
use core::pin::{Pin, pin};
use core::ptr::{copy_nonoverlapping, write_bytes};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use kernel_sync::queues::waiter_queue::WaiterQueue;
use kernel_types::arch::PageFlags;
use kernel_types::memory::{KernelMapping, RangeManager};
use kernel_types::status::PageMapError;
use spin::Mutex;

struct DeliveryInner {
    completion: Option<IoRequestOutput>,
    waiter: Option<Waker>,
}

pub struct MessageDelivery {
    inner: Mutex<DeliveryInner>,
}

impl Debug for MessageDelivery {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MessageDelivery")
            .finish_non_exhaustive()
    }
}

impl MessageDelivery {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(DeliveryInner {
                completion: None,
                waiter: None,
            }),
        })
    }

    pub fn complete(&self, output: IoRequestOutput) -> bool {
        let waiter = {
            let mut inner = self.inner.lock();
            if inner.completion.is_some() {
                return false;
            }
            inner.completion = Some(output);
            inner.waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
        true
    }
}

pub(crate) struct MessageReceipt(pub Arc<MessageDelivery>);

impl Future for MessageReceipt {
    type Output = IoRequestOutput;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoRequestOutput> {
        let mut inner = self.0.inner.lock();
        if let Some(output) = inner.completion {
            return Poll::Ready(output);
        }
        if let Some(waiter) = &mut inner.waiter {
            waiter.clone_from(cx.waker());
        } else {
            inner.waiter = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

impl Drop for MessageReceipt {
    fn drop(&mut self) {
        self.0.complete(IoRequestOutput::error(IO_STATUS_CANCELLED));
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QueueLayout {
    pub consumed: u64,
    pub published: u64,
    pub descriptors: u64,
    pub payload: u64,
    pub slots: u32,
    pub bytes: u32,
}

#[repr(C)]
pub struct MessageSend {
    pub data: u64,
    pub handles: u64,
    pub kind: u32,
    pub length: u32,
    pub count: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct Attachment {
    pub handle: u64,
    pub rights: u64,
}

#[repr(C)]
struct Descriptor {
    sequence: u64,
    sender: u64,
    kind: u32,
    offset: u32,
    length: u32,
    count: u16,
    flags: u16,
}

#[derive(Debug)]
pub struct Packet {
    pub sender: u64,
    pub kind: u32,
    pub data: Vec<u8>,
    pub handles: Vec<HandleEntry>,
    pub delivery: Option<Arc<MessageDelivery>>,
}

struct Pending {
    bytes: usize,
    handles: Vec<HandleEntry>,
}

struct Ring {
    view: UserView,
    pages: KernelMapping,
    layout: QueueLayout,
    head: u64,
    tail: u64,
    cursor: usize,
    used: usize,
    unclaimed: usize,
    outstanding: VecDeque<Pending>,
}

impl Ring {
    fn allocate(
        memory: &Arc<UserMemoryPins>,
        tracker: &Arc<RangeManager>,
        slots: u32,
        bytes: u32,
    ) -> Result<Self, PageMapError> {
        if !(4..=4096).contains(&slots) || !(1..=4194304).contains(&bytes) {
            return Err(PageMapError::NoMemory);
        }
        let page = base_page_size();
        let payload =
            align_up_to_base_page(page + 16 + slots as u64 * size_of::<Descriptor>() as u64)
                .unwrap();
        let bytes = align_up_to_base_page(bytes as u64).unwrap();
        let mut outstanding = VecDeque::new();
        outstanding
            .try_reserve_exact(slots as usize)
            .map_err(|_| PageMapError::NoMemory)?;
        let pages = allocate_auto_kernel_mapping(
            payload + bytes,
            PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE,
        )?;
        let view = UserView::reserve(memory, tracker, payload + bytes * 2)?;
        unsafe {
            write_bytes(
                pages.address().as_u64() as *mut u8,
                0,
                pages.size() as usize,
            );
            view.map(payload + bytes * 2, None, |offset| {
                let address = pages.address()
                    + if offset >= payload + bytes {
                        offset - bytes
                    } else {
                        offset
                    };
                kernel_virt_to_phys(address).map(|(_, phys)| (phys, offset < page))
            })?;
        }
        let base = view.address.as_u64();
        let layout = QueueLayout {
            consumed: base,
            published: base + page,
            descriptors: base + page + 16,
            payload: base + payload,
            slots,
            bytes: bytes as u32,
        };
        Ok(Self {
            view,
            pages,
            layout,
            head: 0,
            tail: 0,
            cursor: 0,
            used: 0,
            unclaimed: 0,
            outstanding,
        })
    }

    fn pointer<T>(&self, address: u64) -> *mut T {
        (self.pages.address().as_u64() + (address - self.layout.consumed)) as *mut T
    }

    fn counter(&self, address: u64) -> &AtomicU64 {
        unsafe { &*self.pointer(address) }
    }

    fn collect(&mut self) -> Result<(), ()> {
        let tail = self.counter(self.layout.consumed).load(Ordering::SeqCst);
        if tail < self.tail || tail > self.head {
            return Err(());
        }
        while self.tail < tail {
            let slot = self.outstanding.pop_front().unwrap();
            self.used -= slot.bytes;
            self.unclaimed -= usize::from(!slot.handles.is_empty());
            self.tail += 1;
        }
        Ok(())
    }

    fn fits(&self, length: usize) -> bool {
        self.outstanding.len() < self.layout.slots as usize
            && length <= self.layout.bytes as usize - self.used
    }

    fn publish(&mut self, packet: Packet) {
        let length = packet.data.len();
        let size = self.layout.bytes as usize;
        let first = length.min(size - self.cursor);
        let desc = Descriptor {
            sequence: self.head,
            sender: packet.sender,
            kind: packet.kind,
            offset: self.cursor as u32,
            length: length as u32,
            count: packet.handles.len() as u16,
            flags: u16::from(packet.delivery.is_some()),
        };
        unsafe {
            let output = self.pointer::<u8>(self.layout.payload);
            copy_nonoverlapping(packet.data.as_ptr(), output.add(self.cursor), first);
            copy_nonoverlapping(packet.data.as_ptr().add(first), output, length - first);
            self.pointer::<Descriptor>(self.layout.descriptors)
                .add((self.head % self.layout.slots as u64) as usize)
                .write(desc);
        }
        if !packet.handles.is_empty() {
            self.unclaimed += 1;
            self.counter(self.layout.published + 8)
                .store(1, Ordering::SeqCst);
        }
        self.outstanding.push_back(Pending {
            bytes: length,
            handles: packet.handles,
        });
        self.cursor = (self.cursor + length) % size;
        self.used += length;
        self.head += 1;
        self.counter(self.layout.published)
            .store(self.head, Ordering::Release);
    }
}

struct QueueState {
    ring: Ring,
    overflow: VecDeque<Packet>,
}

impl QueueState {
    fn drain(&mut self) -> Result<(), ()> {
        self.ring.collect()?;
        while self
            .overflow
            .front()
            .is_some_and(|packet| self.ring.fits(packet.data.len()))
        {
            let packet = self.overflow.pop_front().unwrap();
            self.ring.publish(packet);
        }
        if self.overflow.is_empty() && self.overflow.capacity() > self.ring.layout.slots as usize {
            self.overflow = VecDeque::new();
        }
        self.ring.counter(self.ring.layout.published + 8).store(
            u64::from(!self.overflow.is_empty() || self.ring.unclaimed != 0),
            Ordering::SeqCst,
        );
        Ok(())
    }
}

pub struct MessageQueue {
    pub system: bool,
    pub receivers: AtomicUsize,
    state: Mutex<Option<QueueState>>,
    changed: WaiterQueue,
}

impl Debug for MessageQueue {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageQueue")
            .field("system", &self.system)
            .finish_non_exhaustive()
    }
}

impl MessageQueue {
    pub fn create(
        memory: &Arc<UserMemoryPins>,
        tracker: &Arc<RangeManager>,
        slots: u32,
        bytes: u32,
        system: bool,
    ) -> Result<Arc<Self>, PageMapError> {
        let ring = Ring::allocate(memory, tracker, slots, bytes)?;
        Ok(Arc::new(Self {
            state: Mutex::new(Some(QueueState {
                ring,
                overflow: VecDeque::new(),
            })),
            changed: WaiterQueue::new(),
            system,
            receivers: AtomicUsize::new(0),
        }))
    }

    pub fn layout(&self) -> Option<QueueLayout> {
        self.state.lock().as_ref().map(|state| state.ring.layout)
    }

    pub fn len(&self) -> usize {
        self.state.lock().as_mut().map_or(0, |state| {
            let _ = state.ring.collect();
            state.ring.outstanding.len() + state.overflow.len()
        })
    }

    pub fn is_closed(&self) -> bool {
        self.state.lock().is_none()
    }

    pub fn shutdown(&self) {
        let old = self.state.lock().take();
        self.changed.notify_all();
        drop(old);
    }

    pub fn notify(&self, tracker: &Arc<RangeManager>, grow: bool) -> Result<QueueLayout, ()> {
        let mut lock = self.state.lock();
        let state = lock.as_mut().ok_or(())?;
        state.ring.collect()?;
        if grow && state.ring.outstanding.is_empty() && !state.overflow.is_empty() {
            let layout = state.ring.layout;
            let slots = (layout.slots * 2).min(4096);
            let bytes = (layout.bytes * 2).min(4194304);
            if (slots, bytes) != (layout.slots, layout.bytes) {
                if let Ok(mut ring) = Ring::allocate(&state.ring.view.memory, tracker, slots, bytes)
                {
                    ring.tail = state.ring.head;
                    ring.head = ring.tail;
                    ring.counter(ring.layout.consumed)
                        .store(ring.tail, Ordering::SeqCst);
                    ring.counter(ring.layout.published)
                        .store(ring.head, Ordering::Release);
                    state.ring = ring;
                }
            }
        }
        state.drain()?;
        let layout = state.ring.layout;
        drop(lock);
        self.changed.notify_all();
        Ok(layout)
    }

    pub fn claim<T>(
        &self,
        sequence: u64,
        install: impl FnOnce(&[HandleEntry]) -> Result<T, ()>,
    ) -> Result<T, ()> {
        let mut lock = self.state.lock();
        let state = lock.as_mut().ok_or(())?;
        let ring = &mut state.ring;
        ring.collect()?;
        let index = sequence.checked_sub(ring.tail).ok_or(())?;
        let slot = ring.outstanding.get_mut(index as usize).ok_or(())?;
        if slot.handles.is_empty() {
            return Err(());
        }
        let result = install(&slot.handles)?;
        slot.handles.clear();
        ring.unclaimed -= 1;
        if ring.unclaimed == 0 && state.overflow.is_empty() {
            ring.counter(ring.layout.published + 8)
                .store(0, Ordering::SeqCst);
        }
        Ok(result)
    }

    pub fn post(&self, packet: Packet) -> Result<(), PageMapError> {
        let mut lock = self.state.lock();
        let state = lock.as_mut().ok_or(PageMapError::TranslationFailed)?;
        let length = packet.data.len();
        if length > state.ring.layout.bytes as usize
            || state
                .ring
                .head
                .checked_add(state.overflow.len() as u64 + 1)
                .is_none()
        {
            return Err(PageMapError::TranslationFailed);
        }
        state.drain().map_err(|_| PageMapError::TranslationFailed)?;
        if state.overflow.is_empty() && state.ring.fits(length) {
            state.ring.publish(packet);
        } else {
            state
                .overflow
                .try_reserve(1)
                .map_err(|_| PageMapError::NoMemory)?;
            state.overflow.push_back(packet);
            state
                .ring
                .counter(state.ring.layout.published + 8)
                .store(1, Ordering::SeqCst);
            let _ = state.drain();
        }
        drop(lock);
        self.changed.notify_all();
        Ok(())
    }

    pub async fn wait(&self, observed: u64) -> Result<u64, ()> {
        let mut waiter = pin!(self.changed.registration());
        poll_fn(|cx| {
            waiter.as_mut().poll_until(cx, || {
                let lock = self.state.lock();
                let Some(state) = lock.as_ref() else {
                    return Some(Err(()));
                };
                (state.ring.head != observed).then_some(Ok(state.ring.head))
            })
        })
        .await
    }
}
