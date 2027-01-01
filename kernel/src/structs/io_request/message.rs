use super::request::IoRequestOutput;
use user_types::message::{
    DESCRIPTORS_OFFSET, Descriptor, FLAG_AWAIT_RECEIPT, MAX_MESSAGE_BYTES, MAX_QUEUE_BYTES, MAX_QUEUE_SLOTS,
    MIN_QUEUE_SLOTS, NOTIFY_OFFSET, NO_OVERFLOW, QueueConfig, QueueLayout,
};
use user_types::object::{ObjectRights, RawHandle};
use user_types::io::{IoOpcode, RequestId};
use user_types::status::{IO_STATUS_CANCELLED, IO_STATUS_INVALID_HANDLE};
use crate::structs::completion_queue::{CompletionQueue, CompletionQueueError, IoCompletionPermit};
use crate::executable::program::{HandleEntry, PROGRAM_MANAGER};
use crate::memory::paging::layout::{align_up_to_base_page, base_page_size};
use crate::memory::paging::map::{allocate_auto_kernel_mapping, kernel_virt_to_phys};
use crate::memory::user_pins::{UserMemoryPins, UserView};
use crate::object_manager::manager::ObjectPayload;
use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};
use core::future::{Future, poll_fn};
use core::mem::{self, size_of};
use core::pin::{Pin, pin};
use core::ptr::{copy_nonoverlapping, write_bytes};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use hashbrown::HashMap;
use kernel_executor::runtime::MAX_PORT_TASK_KEY;
use kernel_sync::completion::{CompletionPermit, TaskCompletion, TaskOutcome, TaskToken};
use kernel_sync::queues::waiter_queue::WaiterQueue;
use kernel_types::arch::PageFlags;
use kernel_types::error::DriverErrorKind;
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

#[derive(Debug)]
pub struct Packet {
    pub sender: u64,
    pub kind: u32,
    pub data: Vec<u8>,
    pub no_overflow: bool,
    pub handles: Vec<HandleEntry>,
    pub delivery: Option<Arc<MessageDelivery>>,
}

pub enum PostError {
    Queue(PageMapError),
    InvalidPointer,
    Full,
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
    capacity: usize,
    unclaimed: usize,
    outstanding: VecDeque<Pending>,
}

impl Ring {
    fn allocate(
        memory: &Arc<UserMemoryPins>,
        tracker: &Arc<RangeManager>,
        slots: u32,
        bytes: u32,
        max_bytes: u32,
    ) -> Result<Self, PageMapError> {
        if !(MIN_QUEUE_SLOTS..=MAX_QUEUE_SLOTS).contains(&slots) || !(1..=MAX_QUEUE_BYTES).contains(&bytes) {
            return Err(PageMapError::NoMemory);
        }
        let page = base_page_size();
        let payload =
            align_up_to_base_page(page + DESCRIPTORS_OFFSET + slots as u64 * size_of::<Descriptor>() as u64)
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
            descriptors: base + page + DESCRIPTORS_OFFSET,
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
            capacity: (bytes as usize).min(max_bytes as usize),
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
            && length <= self.capacity - self.used
    }

    fn publish(&mut self, packet: Packet) {
        let length = packet.data.len();
        self.write_payload(&packet.data);
        self.commit(packet, length);
    }

    fn write_payload(&self, bytes: &[u8]) {
        let first = bytes.len().min(self.layout.bytes as usize - self.cursor);
        let output = self.pointer::<u8>(self.layout.payload);
        unsafe {
            copy_nonoverlapping(bytes.as_ptr(), output.add(self.cursor), first);
            if first < bytes.len() {
                copy_nonoverlapping(bytes.as_ptr().add(first), output, bytes.len() - first);
            }
        }
    }

    fn commit(&mut self, packet: Packet, length: usize) {
        let desc = Descriptor {
            sequence: self.head,
            sender: packet.sender,
            kind: packet.kind,
            offset: self.cursor as u32,
            length: length as u32,
            count: packet.handles.len() as u16,
            flags: if packet.delivery.is_some() { FLAG_AWAIT_RECEIPT } else { 0 },
        };
        unsafe {
            self.pointer::<Descriptor>(self.layout.descriptors)
                .add((self.head % self.layout.slots as u64) as usize)
                .write(desc);
        }
        if !packet.handles.is_empty() {
            self.unclaimed += 1;
            self.counter(self.layout.published + NOTIFY_OFFSET)
                .store(1, Ordering::SeqCst);
        }
        self.outstanding.push_back(Pending {
            bytes: length,
            handles: packet.handles,
        });
        self.cursor += length;
        if self.cursor >= self.layout.bytes as usize {
            self.cursor -= self.layout.bytes as usize;
        }
        self.used += length;
        self.head += 1;
        self.counter(self.layout.published)
            .store(self.head, Ordering::Release);
    }
}

static NEXT_WAIT_ID: AtomicU64 = AtomicU64::new(MAX_PORT_TASK_KEY + 1);

struct MessageWait {
    id: RequestId,
    queue: Weak<CompletionQueue>,
    permit: IoCompletionPermit<u64>,
}

impl MessageWait {
    fn complete(self, output: IoRequestOutput) {
        self.permit.complete(TaskCompletion {
            task: TaskToken::from_raw(self.id as usize).unwrap(),
            key: self.id,
            outcome: TaskOutcome::Completed(output.into()),
        });
        if let Some(queue) = self.queue.upgrade() {
            queue.message_waits.lock().remove(&self.id);
        }
    }
}

#[derive(Default)]
struct MessageWaits {
    first: Option<MessageWait>,
    rest: HashMap<RequestId, MessageWait>,
}

impl MessageWaits {
    fn complete(self, output: IoRequestOutput) {
        if let Some(wait) = self.first {
            wait.complete(output);
        }
        for wait in self.rest.into_values() {
            wait.complete(output);
        }
    }
}

struct QueueState {
    waits: MessageWaits,
    ring: Ring,
    overflow: VecDeque<Packet>,
    pending_bytes: usize,
    config: QueueConfig,
}

impl QueueState {
    fn can_publish(&mut self, length: usize, no_overflow: bool) -> Result<bool, PostError> {
        if length > self.ring.capacity
            || self
                .ring
                .head
                .checked_add(self.overflow.len() as u64 + 1)
                .is_none()
        {
            return Err(PostError::Queue(PageMapError::TranslationFailed));
        }
        self.drain().map_err(|_| PostError::Queue(PageMapError::TranslationFailed))?;
        if self.overflow.is_empty() && self.ring.fits(length) {
            return Ok(true);
        }
        let config = self.config;
        if no_overflow || config.flags & NO_OVERFLOW != 0
            || (config.max_pending_messages != 0 && self.overflow.len() >= config.max_pending_messages as usize)
            || (config.max_pending_bytes != 0 && length > config.max_pending_bytes as usize - self.pending_bytes)
        {
            return Err(PostError::Full);
        }
        Ok(false)
    }

    fn enqueue_overflow(&mut self, packet: Packet) -> Result<(), PageMapError> {
        self.overflow
            .try_reserve(1)
            .map_err(|_| PageMapError::NoMemory)?;
        self.pending_bytes += packet.data.len();
        self.overflow.push_back(packet);
        self.ring
            .counter(self.ring.layout.published + NOTIFY_OFFSET)
            .store(1, Ordering::SeqCst);
        let _ = self.drain();
        Ok(())
    }

    fn drain(&mut self) -> Result<(), ()> {
        self.ring.collect()?;
        while self
            .overflow
            .front()
            .is_some_and(|packet| self.ring.fits(packet.data.len()))
        {
            let packet = self.overflow.pop_front().unwrap();
            self.pending_bytes -= packet.data.len();
            self.ring.publish(packet);
        }
        if self.overflow.is_empty() && self.overflow.capacity() > self.ring.layout.slots as usize {
            self.overflow = VecDeque::new();
        }
        let notify = self.ring.counter(self.ring.layout.published + NOTIFY_OFFSET);
        let required = !self.overflow.is_empty() || self.ring.unclaimed != 0;
        if required || notify.load(Ordering::Relaxed) != 0 {
            notify.store(u64::from(required), Ordering::SeqCst);
        }
        Ok(())
    }
}

pub struct MessageQueue {
    pub owner_pid: Option<u64>,
    pub receivers: AtomicUsize,
    closed: AtomicBool,
    state: Mutex<Option<QueueState>>,
    changed: WaiterQueue,
}

impl Debug for MessageQueue {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageQueue")
            .field("owner_pid", &self.owner_pid)
            .finish_non_exhaustive()
    }
}

impl MessageQueue {
    pub fn create(
        memory: &Arc<UserMemoryPins>,
        tracker: &Arc<RangeManager>,
        mut config: QueueConfig,
        owner_pid: Option<u64>,
    ) -> Result<Arc<Self>, PageMapError> {
        if config.max_slots == 0 {
            config.max_slots = MAX_QUEUE_SLOTS;
        }
        if config.max_bytes == 0 {
            config.max_bytes = MAX_QUEUE_BYTES;
        }
        let ring = Ring::allocate(memory, tracker, config.slots, config.bytes, config.max_bytes)?;
        Ok(Arc::new(Self {
            state: Mutex::new(Some(QueueState {
                waits: MessageWaits::default(),
                ring,
                overflow: VecDeque::new(),
                pending_bytes: 0,
                config,
            })),
            changed: WaiterQueue::new(),
            owner_pid,
            receivers: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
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
        self.closed.load(Ordering::Acquire)
    }

    pub fn shutdown(&self) {
        let mut state = self.state.lock();
        let old = state.take();
        self.closed.store(true, Ordering::Release);
        drop(state);
        self.changed.notify_all();
        if let Some(state) = old {
            state.waits.complete(IoRequestOutput::error(IO_STATUS_INVALID_HANDLE));
        }
    }

    pub(crate) fn submit_wait(
        self: &Arc<Self>,
        queue: &Arc<CompletionQueue>,
        observed: u64,
        token: u64,
    ) -> Result<RequestId, CompletionQueueError> {
        let permit = queue.reserve_completion(&queue.default_domain, IoOpcode::MqWait, token)?;
        let id = NEXT_WAIT_ID.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
            (id <= i64::MAX as u64).then_some(id + 1)
        }).map_err(|_| CompletionQueueError::TaskTableFull)?;
        let mut wait = MessageWait { id, queue: Weak::new(), permit };
        let mut lock = self.state.lock();
        let output = match lock.as_mut() {
            Some(state) if state.ring.head == observed => {
                let mut pending = queue.message_waits.lock();
                if queue.is_closed() {
                    return Err(CompletionQueueError::Closed);
                }
                pending.try_reserve(1).map_err(|_| CompletionQueueError::AllocationFailed)?;
                wait.queue = Arc::downgrade(queue);
                if state.waits.first.is_none() {
                    state.waits.first = Some(wait);
                } else {
                    state.waits.rest.try_reserve(1).map_err(|_| CompletionQueueError::AllocationFailed)?;
                    state.waits.rest.insert(id, wait);
                }
                pending.insert(id, self.clone());
                return Ok(id);
            }
            Some(state) => IoRequestOutput::success(state.ring.head, 0),
            None => IoRequestOutput::error(IO_STATUS_INVALID_HANDLE),
        };
        drop(lock);
        wait.complete(output);
        Ok(id)
    }

    pub(crate) fn cancel_wait(&self, id: RequestId) -> bool {
        let mut lock = self.state.lock();
        let Some(state) = lock.as_mut() else { return false };
        let wait = if state.waits.first.as_ref().is_some_and(|wait| wait.id == id) {
            state.waits.first.take()
        } else {
            state.waits.rest.remove(&id)
        };
        let Some(wait) = wait else { return false };
        drop(lock);
        wait.complete(IoRequestOutput::error(IO_STATUS_CANCELLED));
        true
    }

    fn update<T, E>(&self, closed: E, op: impl FnOnce(&mut QueueState) -> Result<T, E>) -> Result<T, E> {
        let mut lock = self.state.lock();
        let state = lock.as_mut().ok_or(closed)?;
        let before = state.ring.head;
        let result = op(state);
        let head = state.ring.head;
        if before != head {
            let waits = mem::take(&mut state.waits);
            drop(lock);
            waits.complete(IoRequestOutput::success(head, 0));
            self.changed.notify_all();
        }
        result
    }

    pub fn notify(&self, tracker: &Arc<RangeManager>, grow: bool) -> Result<QueueLayout, ()> {
        self.update((), |state| {
            state.ring.collect()?;
            if grow && state.ring.outstanding.is_empty() && !state.overflow.is_empty() {
                let layout = state.ring.layout;
                let slots = (layout.slots * 2).min(state.config.max_slots);
                let bytes = (layout.bytes * 2).min(state.config.max_bytes).max(layout.bytes);
                if (slots, bytes) != (layout.slots, layout.bytes) {
                    if let Ok(mut ring) = Ring::allocate(
                        &state.ring.view.memory, tracker, slots, bytes, state.config.max_bytes,
                    ) {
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
            Ok(state.ring.layout)
        })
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
            ring.counter(ring.layout.published + NOTIFY_OFFSET)
                .store(0, Ordering::SeqCst);
        }
        Ok(result)
    }

    pub fn post_user(
        &self,
        mut packet: Packet,
        memory: &Arc<UserMemoryPins>,
        address: u64,
        length: usize,
    ) -> Result<(), PostError> {
        self.update(PostError::Queue(PageMapError::TranslationFailed), |state| {
            let direct = state.can_publish(length, packet.no_overflow)?;
            if length != 0 {
                let mut memory = memory.lock();
                let page = base_page_size();
                if !direct || length as u64 > page - (address & (page - 1)) {
                    memory.validate_user_range(address, length, false).map_err(|_| PostError::InvalidPointer)?;
                }
                if direct {
                    let ring = &state.ring;
                    let first = length.min(ring.layout.bytes as usize - ring.cursor);
                    let output = ring.pointer::<u8>(ring.layout.payload);
                    unsafe {
                        memory.copy_from_user(address, output.add(ring.cursor), first)
                            .map_err(|_| PostError::InvalidPointer)?;
                        if first < length {
                            memory.copy_from_user(address + first as u64, output, length - first)
                                .map_err(|_| PostError::InvalidPointer)?;
                        }
                    }
                } else {
                    packet.data.try_reserve_exact(length).map_err(|_| PostError::Queue(PageMapError::NoMemory))?;
                    unsafe {
                        memory.copy_from_user(address, packet.data.as_mut_ptr(), length)
                            .map_err(|_| PostError::InvalidPointer)?;
                        packet.data.set_len(length);
                    }
                }
            }
            if direct {
                state.ring.commit(packet, length);
            } else {
                state.enqueue_overflow(packet).map_err(PostError::Queue)?;
            }
            Ok(())
        })
    }

    pub fn post(&self, packet: Packet) -> Result<(), PostError> {
        self.update(PostError::Queue(PageMapError::TranslationFailed), |state| {
            let length = packet.data.len();
            if state.can_publish(length, packet.no_overflow)? {
                state.ring.publish(packet);
            } else {
                state.enqueue_overflow(packet).map_err(PostError::Queue)?;
            }
            Ok(())
        })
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

pub extern "C" fn kernel_mq_open(handle: RawHandle, requestor_pid: u64) -> Result<*const (), DriverErrorKind> {
    let caller = PROGRAM_MANAGER.get(requestor_pid).ok_or(DriverErrorKind::DeviceRemoving)?;
    let caller = caller.read();
    if caller.terminating {
        return Err(DriverErrorKind::DeviceRemoving);
    }
    let entry = caller.resolve_handle_for(handle, ObjectRights::SUBMIT)
        .map_err(|_| DriverErrorKind::InvalidParameter)?;
    let ObjectPayload::Queue(queue) = &entry.object.payload else {
        return Err(DriverErrorKind::InvalidParameter);
    };
    if queue.owner_pid != Some(requestor_pid) || queue.is_closed() {
        return Err(DriverErrorKind::InvalidParameter);
    }
    Ok(Arc::into_raw(queue.clone()).cast())
}

pub unsafe extern "C" fn kernel_mq_closed(target: *const ()) -> bool {
    unsafe { &*target.cast::<MessageQueue>() }.is_closed()
}

pub unsafe extern "C" fn kernel_mq_send(
    target: *const (),
    kind: u32,
    data: &[u8],
) -> Result<(), DriverErrorKind> {
    if data.len() > MAX_MESSAGE_BYTES as usize {
        return Err(DriverErrorKind::InvalidParameter);
    }
    let queue = unsafe { &*target.cast::<MessageQueue>() };
    queue.update(DriverErrorKind::DeviceRemoving, |state| {
        match state.can_publish(data.len(), true) {
            Ok(true) => {}
            Ok(false) | Err(PostError::Full) => return Err(DriverErrorKind::DeviceNotReady),
            Err(_) => return Err(DriverErrorKind::InvalidParameter),
        }
        let packet = Packet {
            sender: 0,
            kind,
            data: Vec::new(),
            no_overflow: true,
            handles: Vec::new(),
            delivery: None,
        };
        state.ring.write_payload(data);
        state.ring.commit(packet, data.len());
        Ok(())
    })
}

pub unsafe extern "C" fn kernel_mq_release(target: *const ()) {
    unsafe { drop(Arc::from_raw(target.cast::<MessageQueue>())) };
}
