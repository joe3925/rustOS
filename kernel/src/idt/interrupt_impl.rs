use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::future::Future;
use core::ops::Deref;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use core::task::{Context, Poll};
use kernel_types::async_ffi::{AbiFuture, FutureExt};
use kernel_types::irq::{
    AtomicIrqMeta, DropHook, HardwareInterruptId, IrqBorrowedHandle, IrqFrame, IrqHandle,
    IrqHandleInner, IrqIsrFn, IrqMeta, IrqWaitResult, MsiBinding, MsiBindingRequest,
    WAITER_CLAIMED, WAITER_FREE, WAITER_MAX_TICKET, WAITER_PREPARING, WAITER_SIGNALED,
    WAITER_WAITING, WaiterSlot,
};
use spin::{Mutex, Once};

use crate::platform::{self, ActivePlatform, InterruptPlatform};

pub type InterruptFrame = <ActivePlatform as InterruptPlatform>::InterruptFrame;
pub(crate) type InterruptEntryOptions =
    <ActivePlatform as InterruptPlatform>::InterruptEntryOptions;

const SLOT_CLOSED: usize = 1 << (usize::BITS - 1);
const SLOT_READERS: usize = SLOT_CLOSED - 1;
const NO_VECTOR: usize = usize::MAX;
const NO_SOURCE: usize = usize::MAX;
const MAX_INTERRUPT_IDS: usize = 1024;
static BINDING_LIFECYCLE: Mutex<()> = Mutex::new(());

#[unsafe(no_mangle)]
pub extern "C" fn irq_handle_create(drop_hook: DropHook) -> IrqHandle {
    let inner = create_irq_handle_inner(drop_hook);
    irq_manager()
        .install_handle(
            NO_VECTOR,
            NO_SOURCE,
            inner,
            kernel_types::irq::IrqHandler::Hard(dummy_isr),
            0,
            false,
            usize::MAX,
            false,
            &InterruptEntryOptions::default(),
        )
        .unwrap_or_else(null_handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn irq_handle_unregister(h: &IrqHandle) {
    irq_manager().unregister_handle(*h);
}

#[unsafe(no_mangle)]
#[cfg_attr(irq_check, irq::context)]
pub extern "C" fn irq_handle_is_closed(h: &IrqHandle) -> bool {
    if h.is_null() {
        return true;
    }

    irq_manager()
        .with_handle(*h, |inner| inner.is_closed())
        .unwrap_or(true)
}

#[unsafe(no_mangle)]
#[cfg_attr(irq_check, irq::context)]
pub extern "C" fn irq_handle_set_user_ctx(h: &IrqHandle, v: usize) {
    let _ = irq_manager().with_handle(*h, |inner| {
        inner.set_user_ctx(v);
    });
}

#[unsafe(no_mangle)]
#[cfg_attr(irq_check, irq::context)]
pub extern "C" fn irq_handle_get_user_ctx(h: &IrqHandle) -> usize {
    irq_manager()
        .with_handle(*h, |inner| inner.user_ctx())
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn irq_handle_signal_one(h: &IrqHandle, meta: IrqMeta) {
    irq_signal(h, meta);
}

#[unsafe(no_mangle)]
pub extern "C" fn irq_handle_signal_exactly_one(h: &IrqHandle, meta: IrqMeta) {
    irq_signal_exactly(h, meta);
}

#[unsafe(no_mangle)]
pub extern "C" fn irq_handle_signal_n(h: &IrqHandle, meta: IrqMeta, n: u32) {
    irq_signal_n(h, meta, n);
}

#[unsafe(no_mangle)]
pub extern "C" fn irq_handle_wait_abi(h: &IrqHandle, _meta: IrqMeta) -> AbiFuture<IrqWaitResult> {
    irq_wait_future(h).into_abi()
}

pub(crate) fn signal_all(handle: &IrqHandle, meta: IrqMeta) {
    irq_signal_all(handle, meta);
}

fn alloc_waiter_slot(handle: &IrqHandleInner) -> Option<usize> {
    for (i, slot) in handle.waiters.iter().enumerate() {
        if slot.try_alloc() {
            return Some(i);
        }
    }

    None
}

fn next_waiter_ticket(handle: &IrqHandleInner) -> usize {
    let ticket = handle
        .waiter_ticket
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1)
        & WAITER_MAX_TICKET;

    if ticket == 0 { 1 } else { ticket }
}

fn try_consume_pending(handle: &IrqHandleInner) -> Option<IrqWaitResult> {
    loop {
        let pending = handle.pending_signals.load(Ordering::Acquire);

        if pending == 0 {
            return None;
        }

        if handle
            .pending_signals
            .compare_exchange(pending, pending - 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let meta = handle.last_meta.load(Ordering::Acquire);
            return Some(IrqWaitResult::ok_n(meta, 1));
        }
    }
}

fn poll_slot(handle: &IrqHandleInner, slot_index: usize, cx: &Context<'_>) -> Poll<IrqWaitResult> {
    let Some(slot) = handle.waiters.get(slot_index) else {
        return Poll::Ready(IrqWaitResult::closed());
    };

    if let Some(result) = slot.take_signaled() {
        return Poll::Ready(result);
    }

    match slot.state() {
        WAITER_WAITING => {
            if handle.is_closed() {
                slot.cancel();
                return Poll::Ready(IrqWaitResult::closed());
            }

            if handle.pending_signals.load(Ordering::Acquire) == 0 {
                return Poll::Pending;
            }

            if !slot.try_withdraw_waiting() {
                return Poll::Pending;
            }
        }

        WAITER_CLAIMED => return Poll::Pending,

        WAITER_SIGNALED => {
            if let Some(result) = slot.take_signaled() {
                return Poll::Ready(result);
            }

            return Poll::Pending;
        }

        WAITER_FREE => return Poll::Ready(IrqWaitResult::rescue()),

        WAITER_PREPARING => {}

        _ => return Poll::Ready(IrqWaitResult::rescue()),
    }

    unsafe {
        slot.set_preparing();
        slot.set_waker_exclusive(cx.waker());
    }

    if handle.is_closed() {
        slot.cancel();
        return Poll::Ready(IrqWaitResult::closed());
    }

    if let Some(result) = try_consume_pending(handle) {
        slot.cancel();
        return Poll::Ready(result);
    }

    let phase_before = handle.signal_phase.load(Ordering::Acquire);
    let ticket = next_waiter_ticket(handle);
    unsafe { slot.publish(ticket) };
    let phase_after = handle.signal_phase.load(Ordering::Acquire);

    if phase_before != phase_after
        || handle.signal_active.load(Ordering::Acquire) != 0
        || handle.pending_signals.load(Ordering::Acquire) != 0
    {
        cx.waker().wake_by_ref();
    }

    Poll::Pending
}

#[inline(never)]
pub(crate) fn create_irq_handle_inner(drop_hook: DropHook) -> Box<IrqHandleInner> {
    assert!(!platform::current_is_in_interrupt());
    Box::new(IrqHandleInner {
        drop_hook: Mutex::new(Some(drop_hook)),
        closed: AtomicBool::new(false),
        user_ctx: AtomicUsize::new(0),
        pending_signals: AtomicUsize::new(0),
        signal_phase: AtomicUsize::new(0),
        signal_active: AtomicUsize::new(0),
        waiter_ticket: AtomicUsize::new(0),
        last_meta: AtomicIrqMeta::new(),
        waiters: core::array::from_fn(|_| WaiterSlot::new()),
    })
}

pub(crate) fn irq_wait_future(handle: &IrqHandle) -> IrqWaitFuture {
    IrqWaitFuture {
        handle: *handle,
        slot: None,
    }
}

pub struct IrqWaitFuture {
    handle: IrqHandle,
    slot: Option<usize>,
}

impl Future for IrqWaitFuture {
    type Output = IrqWaitResult;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = unsafe { self.get_unchecked_mut() };

        let Some(poll) = irq_manager().with_handle(this.handle, |handle| {
            if handle.is_closed() {
                return Poll::Ready(IrqWaitResult::closed());
            }

            if let Some(slot) = this.slot {
                let poll = poll_slot(handle, slot, cx);

                if matches!(poll, Poll::Ready(_)) {
                    this.slot = None;
                }

                return poll;
            }

            if let Some(result) = try_consume_pending(handle) {
                return Poll::Ready(result);
            }

            let Some(slot) = alloc_waiter_slot(handle) else {
                return Poll::Ready(IrqWaitResult::rescue());
            };

            this.slot = Some(slot);

            let poll = poll_slot(handle, slot, cx);

            if matches!(poll, Poll::Ready(_)) {
                this.slot = None;
            }

            poll
        }) else {
            this.slot = None;
            return Poll::Ready(IrqWaitResult::closed());
        };

        poll
    }
}

impl Drop for IrqWaitFuture {
    fn drop(&mut self) {
        let Some(slot) = self.slot.take() else {
            return;
        };

        let _ = irq_manager().with_handle(self.handle, |handle| {
            handle.cancel_waiter(slot);
        });
    }
}

#[repr(C)]
struct IrqReg {
    id: usize,
    generation: usize,
    source: usize,
    handler: kernel_types::irq::IrqHandlerDescriptor,
    ctx: usize,
    owner_cpu: usize,
    inner: Box<IrqHandleInner>,
    #[cfg(all(target_arch = "x86_64", feature = "kernel-bench"))]
    before_dispatch: Option<unsafe extern "C" fn(*mut crate::scheduling::state::State)>,
}

extern "C" fn dummy_isr(_: u32, _: u32, _: &mut IrqFrame, _: IrqBorrowedHandle, _: usize) -> bool {
    false
}

#[repr(C)]
pub(crate) struct VectorSlot {
    single: AtomicPtr<IdMapEntry>,
    local: AtomicPtr<AtomicPtr<IdMapEntry>>,
    head: AtomicPtr<IdMapEntry>,
    tail: AtomicPtr<IdMapEntry>,
    users: AtomicUsize,
    owner_cpu: AtomicUsize,
}

impl VectorSlot {
    const fn new() -> Self {
        Self {
            single: AtomicPtr::new(core::ptr::null_mut()),
            local: AtomicPtr::new(core::ptr::null_mut()),
            head: AtomicPtr::new(core::ptr::null_mut()),
            tail: AtomicPtr::new(core::ptr::null_mut()),
            users: AtomicUsize::new(0),
            owner_cpu: AtomicUsize::new(usize::MAX),
        }
    }

    fn refresh_single(&self) {
        let mut entry = self.head.load(Ordering::Relaxed);
        let mut single: *mut IdMapEntry = core::ptr::null_mut();
        while let Some(current) = unsafe { entry.as_ref() } {
            if current.access.load(Ordering::Acquire) & SLOT_CLOSED == 0 {
                if !single.is_null() {
                    self.single.store(core::ptr::null_mut(), Ordering::Release);
                    return;
                }
                single = entry;
            }
            entry = current.vector_next.load(Ordering::Relaxed);
        }
        self.single.store(single, Ordering::Release);
    }
}

#[unsafe(no_mangle)]
pub(crate) static IRQ_VECTORS: [VectorSlot; MAX_INTERRUPT_IDS] =
    [const { VectorSlot::new() }; MAX_INTERRUPT_IDS];

#[repr(C)]
pub(crate) struct IdMapEntry {
    access: AtomicUsize,
    id: AtomicUsize,
    vector: usize,
    local_cpu: Option<usize>,
    next: Option<&'static IdMapEntry>,
    vector_next: AtomicPtr<IdMapEntry>,
    registration: UnsafeCell<core::mem::MaybeUninit<IrqReg>>,
    soft_pending: UnsafeCell<SoftPending>,
}

pub(crate) const IRQ_VECTOR_SIZE: usize = core::mem::size_of::<VectorSlot>();
pub(crate) const IRQ_VECTOR_SINGLE_OFF: usize = core::mem::offset_of!(VectorSlot, single);
pub(crate) const IRQ_VECTOR_LOCAL_OFF: usize = core::mem::offset_of!(VectorSlot, local);
pub(crate) const IRQ_ACCESS_OFF: usize = core::mem::offset_of!(IdMapEntry, access);
pub(crate) const IRQ_VECTOR_OFF: usize = core::mem::offset_of!(IdMapEntry, vector);
const IRQ_REGISTRATION_OFF: usize = core::mem::offset_of!(IdMapEntry, registration);
const IRQ_DESCRIPTOR_OFF: usize = IRQ_REGISTRATION_OFF + core::mem::offset_of!(IrqReg, handler);
pub(crate) const IRQ_KIND_OFF: usize = IRQ_DESCRIPTOR_OFF + core::mem::offset_of!(kernel_types::irq::IrqHandlerDescriptor, kind);
pub(crate) const IRQ_HARD_OFF: usize = IRQ_DESCRIPTOR_OFF + core::mem::offset_of!(kernel_types::irq::IrqHandlerDescriptor, hard);
pub(crate) const IRQ_TOP_OFF: usize = IRQ_DESCRIPTOR_OFF + core::mem::offset_of!(kernel_types::irq::IrqHandlerDescriptor, top);
pub(crate) const IRQ_CONTEXT_OFF: usize = IRQ_REGISTRATION_OFF + core::mem::offset_of!(IrqReg, ctx);
pub(crate) const IRQ_INNER_OFF: usize = IRQ_REGISTRATION_OFF + core::mem::offset_of!(IrqReg, inner);
#[cfg(all(target_arch = "x86_64", feature = "kernel-bench"))]
pub(crate) const IRQ_BEFORE_DISPATCH_OFF: usize =
    IRQ_REGISTRATION_OFF + core::mem::offset_of!(IrqReg, before_dispatch);
#[cfg(not(all(target_arch = "x86_64", feature = "kernel-bench")))]
pub(crate) const IRQ_BEFORE_DISPATCH_OFF: usize = 0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SoftState {
    Idle,
    Queued,
    Running,
}

struct SoftPending {
    state: SoftState,
    count: u64,
    next: *mut IdMapEntry,
}

#[repr(C)]
pub(crate) struct SoftIrqQueue {
    head: AtomicPtr<IdMapEntry>,
    tail: AtomicPtr<IdMapEntry>,
}

pub(crate) const SOFT_IRQ_QUEUE_HEAD_OFF: usize = core::mem::offset_of!(SoftIrqQueue, head);

impl SoftIrqQueue {
    pub(crate) const fn new() -> Self {
        Self {
            head: AtomicPtr::new(core::ptr::null_mut()),
            tail: AtomicPtr::new(core::ptr::null_mut()),
    }
}

    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.head.load(Ordering::Relaxed).is_null()
    }

    unsafe fn push_back(&self, entry: *mut IdMapEntry) {
        unsafe { (*(*entry).soft_pending.get()).next = core::ptr::null_mut() };
        let tail = self.tail.load(Ordering::Relaxed);
        if tail.is_null() {
            self.head.store(entry, Ordering::Relaxed);
        } else {
            unsafe { (*(*tail).soft_pending.get()).next = entry };
        }
        self.tail.store(entry, Ordering::Relaxed);
    }
}

unsafe impl Sync for IdMapEntry {}

impl IdMapEntry {
    fn try_read(&self) -> Option<IrqReadGuard<'_>> {
        if self.local_cpu.is_some() {
            return Some(IrqReadGuard { entry: self });
        }
        let previous = self.access.fetch_add(1, Ordering::Acquire);
        let guard = IrqReadGuard { entry: self };
        if previous & SLOT_CLOSED != 0 {
            return None;
        }
        Some(guard)
    }
}

struct IrqReadGuard<'a> {
    entry: &'a IdMapEntry,
}

impl Deref for IrqReadGuard<'_> {
    type Target = IrqReg;

    fn deref(&self) -> &IrqReg {
        unsafe { (&*self.entry.registration.get()).assume_init_ref() }
    }
}

impl Drop for IrqReadGuard<'_> {
    fn drop(&mut self) {
        if self.entry.local_cpu.is_none() {
        self.entry.access.fetch_sub(1, Ordering::Release);
        }
    }
}

struct VectorAllocEntry {
    allocated: AtomicBool,
    users: AtomicUsize,
}

impl VectorAllocEntry {
    fn new() -> Self {
        Self {
            allocated: AtomicBool::new(false),
            users: AtomicUsize::new(0),
        }
    }
}

static VECTOR_ALLOC: Once<[VectorAllocEntry; 256]> = Once::new();

fn vector_alloc_table() -> &'static [VectorAllocEntry; 256] {
    VECTOR_ALLOC.call_once(|| core::array::from_fn(|_| VectorAllocEntry::new()))
}

struct VectorAllocator;

impl VectorAllocator {
    fn is_dynamic(vector: u8) -> bool {
        platform::is_dynamic_vector(vector)
    }

    fn alloc() -> Option<u8> {
        for vec in platform::dynamic_vector_range() {
            if Self::reserve(vec) {
                return Some(vec);
            }
        }

        None
    }

    fn reserve(vector: u8) -> bool {
        if !Self::is_dynamic(vector) {
            return false;
        }

        let state = &vector_alloc_table()[vector as usize];

        state
            .allocated
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn reserve_for_registration(vector: u8) -> bool {
        if !Self::is_dynamic(vector) {
            return true;
        }

        let state = &vector_alloc_table()[vector as usize];

        if !state.allocated.load(Ordering::Acquire) {
            let _ =
                state
                    .allocated
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire);
        }

        state
            .users
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn release_after_unregister(vector: u8) {
        if !Self::is_dynamic(vector) {
            return;
        }

        let state = &vector_alloc_table()[vector as usize];
        let prev = state.users.fetch_sub(1, Ordering::AcqRel);

        if prev == 1 {
            state.allocated.store(false, Ordering::Release);
        }
    }
}

pub struct IrqManager {
    id_map: AtomicPtr<IdMapEntry>,
    entries: Mutex<Vec<&'static IdMapEntry>>,
    next_id: AtomicUsize,
}

impl IrqManager {
    fn new() -> Self {
        Self {
            id_map: AtomicPtr::new(core::ptr::null_mut()),
            entries: Mutex::new(Vec::new()),
            next_id: AtomicUsize::new(1),
        }
    }

    fn install_handle(
        &self,
        vector: usize,
        source: usize,
        inner: Box<IrqHandleInner>,
        handler: kernel_types::irq::IrqHandler,
        ctx: usize,
        exclusive: bool,
        mut owner_cpu: usize,
        cpu_local: bool,
        _entry_options: &InterruptEntryOptions,
    ) -> Option<IrqHandle> {
        assert!(!platform::current_is_in_interrupt());
        let mut entries = self.entries.lock();
        let slot = if vector == NO_VECTOR {
            None
        } else {
            let slot = IRQ_VECTORS.get(vector)?;
            if cpu_local {
                if !slot.head.load(Ordering::Relaxed).is_null() {
                return None;
                }
                if owner_cpu >= platform::MAX_CPUS {
                    return None;
                }
                let mut local = slot.local.load(Ordering::Relaxed);
                if local.is_null() {
                    let heads: Box<[_]> = (0..platform::MAX_CPUS)
                        .map(|_| AtomicPtr::new(core::ptr::null_mut()))
                        .collect();
                    local = Box::leak(heads).as_mut_ptr();
                    slot.local.store(local, Ordering::Release);
                }
                if !unsafe { &*local.add(owner_cpu) }
                    .load(Ordering::Relaxed)
                    .is_null()
                {
                    return None;
                }
            } else {
                if !slot.local.load(Ordering::Relaxed).is_null()
                    || (exclusive && slot.users.load(Ordering::Relaxed) != 0)
                {
                    return None;
                }
                if slot.users.load(Ordering::Relaxed) == 0 {
                    slot.owner_cpu.store(owner_cpu, Ordering::Relaxed);
                } else {
                    owner_cpu = slot.owner_cpu.load(Ordering::Relaxed);
                }
            }
            Some(slot)
        };
        let id = self
            .next_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .ok()?;
        let handle = IrqHandle { id, generation: id };
        let local_cpu = cpu_local.then_some(owner_cpu);
        if let Some(slot) = slot {
            slot.single.store(core::ptr::null_mut(), Ordering::Release);
        }
        let entry = if let Some(entry) = entries.iter().copied().find(|entry| {
            entry.vector == vector
                && entry.local_cpu == local_cpu
                && entry.id.load(Ordering::Acquire) == 0
        }) {
            entry
        } else {
            let entry: &'static IdMapEntry = Box::leak(Box::new(IdMapEntry {
                access: AtomicUsize::new(SLOT_CLOSED),
                id: AtomicUsize::new(0),
                vector,
                local_cpu,
                next: unsafe { self.id_map.load(Ordering::Acquire).as_ref() },
                vector_next: AtomicPtr::new(core::ptr::null_mut()),
                registration: UnsafeCell::new(core::mem::MaybeUninit::uninit()),
                soft_pending: UnsafeCell::new(SoftPending {
                    state: SoftState::Idle,
                    count: 0,
                    next: core::ptr::null_mut(),
                }),
            }));
            entries.push(entry);
            let address = core::ptr::from_ref(entry).cast_mut();
            self.id_map.store(address, Ordering::Release);
            if let Some(slot) = slot.filter(|_| !cpu_local) {
                let tail = slot.tail.load(Ordering::Relaxed);
                if let Some(tail) = unsafe { tail.as_ref() } {
                    tail.vector_next.store(address, Ordering::Release);
                } else {
                    slot.head.store(address, Ordering::Release);
                }
                slot.tail.store(address, Ordering::Release);
            }
            entry
        };
        unsafe {
            (*entry.registration.get()).write(IrqReg {
                id,
                generation: id,
                source,
                handler: handler.descriptor(),
                ctx,
                owner_cpu,
                inner,
                #[cfg(all(target_arch = "x86_64", feature = "kernel-bench"))]
                before_dispatch: _entry_options.before_dispatch,
            });
            *entry.soft_pending.get() = SoftPending {
                state: SoftState::Idle,
                count: 0,
                next: core::ptr::null_mut(),
            };
        }
        entry.id.store(id, Ordering::Release);
        entry.access.fetch_and(SLOT_READERS, Ordering::Release);
        if let Some(slot) = slot {
            if cpu_local {
                unsafe { &*slot.local.load(Ordering::Relaxed).add(owner_cpu) }
                    .store(core::ptr::from_ref(entry).cast_mut(), Ordering::Release);
            } else {
                slot.refresh_single();
            }
            slot.users.fetch_add(1, Ordering::Release);
        }
        Some(handle)
    }

    fn with_handle<R>(&self, handle: IrqHandle, f: impl FnOnce(&IrqHandleInner) -> R) -> Option<R> {
        if handle.is_null() {
            return None;
        }
        let mut entry = unsafe { self.id_map.load(Ordering::Acquire).as_ref() };
        while let Some(current) = entry {
            if current.id.load(Ordering::Acquire) == handle.id {
                let registration = current.try_read()?;
                if registration.id != handle.id || registration.generation != handle.generation {
                    return None;
                }
                return Some(f(&registration.inner));
            }
            entry = current.next;
        }
        None
    }

    fn unregister_handle(&self, handle: IrqHandle) {
        assert!(!platform::current_is_in_interrupt());
        if handle.is_null() {
            return;
        }
        let lifecycle = BINDING_LIFECYCLE.lock();
        let entries = self.entries.lock();
        let Some(entry) = entries
            .iter()
            .copied()
            .find(|entry| entry.id.load(Ordering::Acquire) == handle.id)
        else {
            return;
        };
        if entry.local_cpu.is_some() {
            return;
        }
        let owner_cpu = {
            let Some(registration) = entry.try_read() else {
                drop(entries);
                drop(lifecycle);
                platform::with_interrupts_disabled(|| {
                    platform::current_percpu()
                        .soft_irq_maintenance
                        .store(true, Ordering::Relaxed);
                    run_irq_maintenance();
                });
                while entry.id.load(Ordering::Acquire) == handle.id {
                    if platform::interrupts_enabled() {
                        crate::scheduling::runtime::runtime::yield_now();
                    } else {
                        core::hint::spin_loop();
                    }
                }
                return;
            };
            if registration.id != handle.id || registration.generation != handle.generation {
                return;
            }
            match registration.handler.kind {
                1 => None,
                _ => Some(registration.owner_cpu),
        }
        };
        entry.access.fetch_or(SLOT_CLOSED, Ordering::AcqRel);
        if entry.vector != NO_VECTOR {
            IRQ_VECTORS[entry.vector].refresh_single();
        }
        drop(entries);
        drop(lifecycle);
        if let Some(owner_cpu) = owner_cpu {
            let owner = crate::structs::per_cpu::percpu_by_id(owner_cpu).unwrap();
            owner.soft_irq_maintenance.store(true, Ordering::Release);
            platform::with_interrupts_disabled(|| {
                if owner_cpu == platform::current_cpu_id() {
                    run_irq_maintenance();
                } else {
                    assert!(platform::send_ipi(
                        *owner.platform_cpu_id.get().unwrap(),
                        platform::scheduler_ipi_vector(),
                    ));
                }
            });
        }
        while entry.access.load(Ordering::Acquire) & SLOT_READERS != 0 {
            if platform::interrupts_enabled() {
                crate::scheduling::runtime::runtime::yield_now();
            } else {
                core::hint::spin_loop();
            }
        }
        let lifecycle = BINDING_LIFECYCLE.lock();
        let registration = unsafe { (*entry.registration.get()).assume_init_read() };
        if entry.vector != NO_VECTOR {
            let slot = &IRQ_VECTORS[entry.vector];
            if slot.users.fetch_sub(1, Ordering::AcqRel) == 1 && registration.source != NO_SOURCE {
                platform::unbind_wired_interrupt(HardwareInterruptId(registration.source as u32));
            }
        }
        registration.inner.close();
        let hook = registration.inner.drop_hook.lock().take();
        if let Some(hook) = hook {
            hook.invoke();
        }
        let owns_vector = registration.source == NO_SOURCE
            || platform::wired_interrupt_id(HardwareInterruptId(registration.source as u32))
                .is_none();
        if entry.vector <= u8::MAX as usize
            && owns_vector
            && VectorAllocator::is_dynamic(entry.vector as u8)
        {
            VectorAllocator::release_after_unregister(entry.vector as u8);
        }
        drop(registration);
        let _entries = self.entries.lock();
        entry.id.store(0, Ordering::Release);
        drop(lifecycle);
    }
}

static IRQ_MANAGER: Once<IrqManager> = Once::new();

pub(crate) fn register_local_interrupt(
    interrupt_id: u32,
    handler: kernel_types::irq::IrqHandler,
    options: InterruptEntryOptions,
) {
    let inner = create_irq_handle_inner(DropHook::new(dummy_drop, 0));
    platform::with_interrupts_disabled(|| {
        ActivePlatform::configure_local_interrupt_entry(interrupt_id, &options);
        irq_manager()
            .install_handle(
                interrupt_id as usize,
                NO_SOURCE,
                inner,
                handler,
                0,
                true,
                platform::current_cpu_id(),
                true,
                &options,
            )
            .expect("cannot register local interrupt");
    });
}

fn irq_manager() -> &'static IrqManager {
    IRQ_MANAGER.call_once(|| IrqManager::new())
}

fn null_handle() -> IrqHandle {
    IrqHandle::null()
}

extern "C" fn dummy_drop(_: usize) {}

extern "C" fn msi_drop(vector: usize) {
    if let Ok(vector) = u8::try_from(vector) {
        platform::unbind_msi(vector);
    }
}

fn register_vector(
    vector: u8,
    handler: kernel_types::irq::IrqHandler,
    ctx: usize,
    source: usize,
    drop_hook: DropHook,
    owner_cpu: usize,
) -> IrqHandle {
    if platform::is_reserved_vector(vector) {
        return null_handle();
    }

    let dynamic = VectorAllocator::is_dynamic(vector);

    if dynamic && !VectorAllocator::reserve_for_registration(vector) {
        return null_handle();
    }

    let inner = create_irq_handle_inner(drop_hook);

    let Some(handle) = irq_manager().install_handle(
        vector as usize,
        source,
        inner,
        handler,
        ctx,
        dynamic,
        owner_cpu,
        false,
        &InterruptEntryOptions::default(),
    ) else {
        if dynamic {
            VectorAllocator::release_after_unregister(vector);
        }

        return null_handle();
    };

    handle
}

pub fn bind_wired_interrupt(
    source: HardwareInterruptId,
    descriptor: &kernel_types::irq::IrqHandlerDescriptor,
    ctx: usize,
) -> IrqHandle {
    assert!(!platform::current_is_in_interrupt());
    let Some(handler) = descriptor.handler() else {
        return null_handle();
    };
    if matches!(handler, kernel_types::irq::IrqHandler::Soft(_)) {
        return null_handle();
    }
    let lifecycle = BINDING_LIFECYCLE.lock();
    let mut owner_cpu = platform::current_cpu_id();
    if let Some(interrupt_id) = platform::wired_interrupt_id(source) {
        let Some(slot) = IRQ_VECTORS.get(interrupt_id as usize) else {
            return null_handle();
        };
        if slot.users.load(Ordering::Acquire) != 0 {
            owner_cpu = slot.owner_cpu.load(Ordering::Relaxed);
        }
    }
    let Some(owner) = crate::structs::per_cpu::percpu_by_id(owner_cpu) else {
        return null_handle();
    };
    #[cfg(target_arch = "x86_64")]
    if !matches!(handler, kernel_types::irq::IrqHandler::Hard(_))
        && owner.soft_irq_stack_top.load(Ordering::Acquire) == 0
    {
        return null_handle();
    }
    let target = *owner.platform_cpu_id.get().unwrap();
    let (interrupt_id, handle, activate) =
        if let Some(interrupt_id) = platform::wired_interrupt_id(source) {
            if interrupt_id as usize >= MAX_INTERRUPT_IDS {
                return null_handle();
            }
            let activate = IRQ_VECTORS[interrupt_id as usize]
                .users
                .load(Ordering::Acquire)
                == 0;
            let inner = create_irq_handle_inner(DropHook::new(dummy_drop, 0));
            let Some(handle) = irq_manager().install_handle(
                interrupt_id as usize,
                source.0 as usize,
                inner,
                handler,
                ctx,
                false,
                owner_cpu,
                false,
                &InterruptEntryOptions::default(),
            ) else {
                return null_handle();
            };
            (interrupt_id, handle, activate)
        } else {
            let Some(vector) = VectorAllocator::alloc() else {
                return null_handle();
            };
            (
                vector as u32,
                register_vector(
                    vector,
                    handler,
                    ctx,
                    source.0 as usize,
                    DropHook::new(dummy_drop, 0),
                    owner_cpu,
                ),
                true,
            )
        };
    if handle.is_null() {
        return handle;
    }
    if activate && !platform::bind_wired_interrupt(source, interrupt_id, target) {
        drop(lifecycle);
        irq_manager().unregister_handle(handle);
        return null_handle();
    }
    handle
}

pub fn bind_msi_interrupt(
    request: &MsiBindingRequest,
    descriptor: &kernel_types::irq::IrqHandlerDescriptor,
    ctx: usize,
) -> Option<MsiBinding> {
    assert!(!platform::current_is_in_interrupt());
    let handler = descriptor.handler()?;
    let target = match request.target.mode {
        kernel_types::irq::MSI_TARGET_ANY => platform::current_platform_cpu_id(),
        kernel_types::irq::MSI_TARGET_PLATFORM_CPU => request.target.platform_cpu_id,
        _ => return None,
    };
    let owner = (0..platform::MAX_CPUS)
        .filter_map(crate::structs::per_cpu::percpu_by_id)
        .find(|cpu| cpu.platform_cpu_id.get().copied() == Some(target));
    let owner_cpu = owner.map(|cpu| cpu.cpu_id as usize).unwrap_or(usize::MAX);
    if !matches!(handler, kernel_types::irq::IrqHandler::Hard(_)) {
        let owner = owner?;
        #[cfg(target_arch = "x86_64")]
        if owner.soft_irq_stack_top.load(Ordering::Acquire) == 0 {
            return None;
        }
        let _ = owner;
    }
    let request = MsiBindingRequest {
        target: kernel_types::irq::MsiTarget::platform_cpu(target),
        ..*request
    };
    let lifecycle = BINDING_LIFECYCLE.lock();
    let vector = VectorAllocator::alloc()?;
    let handle = register_vector(
        vector,
        handler,
        ctx,
        NO_SOURCE,
        DropHook::new(msi_drop, vector as usize),
        owner_cpu,
    );
    if handle.is_null() {
        return None;
    }
    let Some(message) = platform::bind_msi(&request, vector) else {
        drop(lifecycle);
        irq_manager().unregister_handle(handle);
        return None;
    };
    Some(MsiBinding { handle, message })
}

pub fn irq_dispatch(interrupt_id: u32, frame: &mut InterruptFrame) {
    let cpu = platform::current_cpu_id() as u32;
    let Some(slot) = IRQ_VECTORS.get(interrupt_id as usize) else {
        return;
    };
    let local = slot.local.load(Ordering::Acquire);
    let (mut entry, tail) = if !local.is_null() {
        let entry = unsafe { &*local.add(cpu as usize) }.load(Ordering::Acquire);
        (entry, entry)
    } else {
        (
            slot.head.load(Ordering::Acquire),
            slot.tail.load(Ordering::Acquire),
        )
    };
    if tail.is_null() {
        return;
    }
    while let Some(current) = unsafe { entry.as_ref() } {
        if let Some(registration) = current.try_read() {
            let frame = unsafe { &mut *(frame as *mut InterruptFrame as *mut IrqFrame) };
            let action;
            #[allow(unused_unsafe)]
            #[cfg_attr(irq_check, irq::trusted(unsafe))]
            unsafe {
                action = match registration.handler.kind {
                    1 => {
                        let hard = registration.handler.hard.unwrap();
                        if hard(
                            interrupt_id,
                            cpu,
                            frame,
                            &*registration.inner,
                            registration.ctx,
                        ) {
                            kernel_types::irq::IrqAction::Handled
                        } else {
                            kernel_types::irq::IrqAction::NotMine
                        }
                    }
                    2 => kernel_types::irq::IrqAction::RunSoft,
                    3 => registration.handler.top.unwrap()(
                        interrupt_id,
                        cpu,
                        frame,
                        &*registration.inner,
                        registration.ctx,
                    ),
                    _ => unreachable!(),
                };
            }
            if action == kernel_types::irq::IrqAction::RunSoft {
                core::mem::forget(registration);
                unsafe { queue_softirq(entry) };
            }
            if action != kernel_types::irq::IrqAction::NotMine {
                break;
            }
        }
        if entry == tail {
            break;
        }
        entry = current.vector_next.load(Ordering::Acquire);
    }
}

#[cfg_attr(irq_check, irq::context)]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn queue_softirq(entry: *mut IdMapEntry) {
    assert!(!platform::interrupts_enabled());
    let current = unsafe { &*entry };
    let registration = IrqReadGuard { entry: current };
    assert_eq!(registration.owner_cpu, platform::current_cpu_id());
    let pending = unsafe { &mut *current.soft_pending.get() };
    pending.count = pending
        .count
        .checked_add(1)
        .expect("soft IRQ count overflow");
    if pending.state == SoftState::Idle {
        pending.state = SoftState::Queued;
        unsafe { platform::current_percpu().soft_irq_queue.push_back(entry) };
        core::mem::forget(registration);
    }
}

#[cfg_attr(irq_check, irq::context)]
#[unsafe(no_mangle)]
pub(crate) extern "C" fn softirq_eligible() -> bool {
    let cpu = platform::current_percpu();
    cpu.irq_depth.load(Ordering::Relaxed) <= 1
        && !platform::current_is_in_interrupt()
        && !cpu.soft_irq_active.load(Ordering::Relaxed)
        && !cpu.soft_irq_queue.is_empty()
}

#[cfg_attr(irq_check, irq::context)]
#[unsafe(no_mangle)]
pub(crate) extern "C" fn run_irq_maintenance() {
    let cpu = platform::current_percpu();
    cpu.soft_irq_kick_pending.store(false, Ordering::Relaxed);
    if !cpu.soft_irq_maintenance.load(Ordering::Acquire) {
        return;
    }
    cpu.soft_irq_maintenance.swap(false, Ordering::AcqRel);
    let queue = &cpu.soft_irq_queue;
    let mut previous: *mut IdMapEntry = core::ptr::null_mut();
    let mut current = queue.head.load(Ordering::Relaxed);
    while let Some(entry) = unsafe { current.as_ref() } {
        let pending = unsafe { &mut *entry.soft_pending.get() };
        let next = pending.next;
        if entry.access.load(Ordering::Acquire) & SLOT_CLOSED != 0 {
            if previous.is_null() {
                queue.head.store(next, Ordering::Relaxed);
            } else {
                unsafe { (*(*previous).soft_pending.get()).next = next };
            }
            if next.is_null() {
                queue.tail.store(previous, Ordering::Relaxed);
            }
            pending.next = core::ptr::null_mut();
            pending.count = 0;
            pending.state = SoftState::Idle;
            entry.access.fetch_sub(1, Ordering::Release);
        } else {
            previous = current;
        }
        current = next;
    }
}

#[cfg_attr(irq_check, irq::context)]
pub(crate) extern "C" fn drain_softirqs() {
    assert!(!platform::interrupts_enabled());
    if !softirq_eligible() {
        return;
    }
    let cpu = platform::current_percpu();
    cpu.soft_irq_active.store(true, Ordering::Relaxed);
    let guard = InterruptGuard::for_irq();
    let queue = &cpu.soft_irq_queue;
    loop {
        let address = queue.head.load(Ordering::Relaxed);
        let Some(entry) = (unsafe { address.as_ref() }) else {
            break;
        };
        let count = {
            let pending = unsafe { &mut *entry.soft_pending.get() };
            queue.head.store(pending.next, Ordering::Relaxed);
            if pending.next.is_null() {
                queue.tail.store(core::ptr::null_mut(), Ordering::Relaxed);
            }
            pending.next = core::ptr::null_mut();
            pending.state = SoftState::Running;
            let count = pending.count.min(u32::MAX as u64) as u32;
            pending.count -= count as u64;
            count
        };
        let registration = IrqReadGuard { entry };
        if entry.access.load(Ordering::Acquire) & SLOT_CLOSED == 0 {
            let callback = registration.handler.soft.unwrap();
            let handle = core::ptr::from_ref(&*registration.inner);
            let ctx = registration.ctx;
            let owner_cpu = registration.owner_cpu as u32;
            assert_ne!(count, 0);
            platform::enable_interrupts();
            #[allow(unused_unsafe)]
            #[cfg_attr(irq_check, irq::trusted(unsafe))]
            unsafe {
                callback(entry.vector as u32, owner_cpu, count, handle, ctx);
            }
            platform::disable_interrupts();
        }
        let pending = unsafe { &mut *entry.soft_pending.get() };
        if entry.access.load(Ordering::Acquire) & SLOT_CLOSED != 0 {
            pending.count = 0;
        }
        if pending.count == 0 {
            pending.state = SoftState::Idle;
        } else {
            pending.state = SoftState::Queued;
            unsafe { queue.push_back(address) };
            core::mem::forget(registration);
        }
    }
    drop(guard);
    cpu.soft_irq_active.store(false, Ordering::Relaxed);
}

pub fn irq_signal(handle: &IrqHandle, meta: IrqMeta) {
    let _ = irq_manager().with_handle(*handle, |inner| {
        inner.signal_one(meta);
    });
}

pub fn irq_signal_exactly(handle: &IrqHandle, meta: IrqMeta) {
    let _ = irq_manager().with_handle(*handle, |inner| {
        inner.ensure_signal_exactly_one(meta);
    });
}

pub fn irq_signal_n(handle: &IrqHandle, meta: IrqMeta, n: u32) {
    let _ = irq_manager().with_handle(*handle, |inner| {
        inner.signal_n(meta, n as usize);
    });
}

pub fn irq_signal_all(handle: &IrqHandle, meta: IrqMeta) {
    let _ = irq_manager().with_handle(*handle, |inner| {
        inner.signal_all(meta);
    });
}

pub unsafe fn irq_borrowed_signal(handle: IrqBorrowedHandle, meta: IrqMeta) {
    let Some(inner) = (unsafe { handle.as_ref() }) else {
        return;
    };

    inner.signal_one(meta);
}

pub unsafe fn irq_borrowed_ensure_signal(handle: IrqBorrowedHandle, meta: IrqMeta) {
    let Some(inner) = (unsafe { handle.as_ref() }) else {
        return;
    };

    inner.ensure_signal_exactly_one(meta);
}

pub unsafe fn irq_borrowed_signal_n(handle: IrqBorrowedHandle, meta: IrqMeta, n: u32) {
    let Some(inner) = (unsafe { handle.as_ref() }) else {
        return;
    };

    inner.signal_n(meta, n as usize);
}

pub unsafe fn irq_borrowed_signal_all(handle: IrqBorrowedHandle, meta: IrqMeta) {
    let Some(inner) = (unsafe { handle.as_ref() }) else {
        return;
    };

    inner.signal_all(meta);
}

pub struct InterruptGuard {
    was_in_interrupt: bool,
    irq_entry: bool,
    _local: core::marker::PhantomData<*mut ()>,
}

impl InterruptGuard {
    pub(crate) fn for_irq() -> Self {
        let context = &platform::current_percpu().is_in_interrupt;
        let was_in_interrupt = context.load(Ordering::Acquire);
        context.store(true, Ordering::Release);
        Self {
            was_in_interrupt,
            irq_entry: true,
            _local: core::marker::PhantomData,
        }
    }

    pub fn new() -> Self {
        let was_in_interrupt = platform::enter_interrupt();
        let irq_entry = platform::current_percpu().irq_depth.load(Ordering::Relaxed) != 0;
        InterruptGuard {
            was_in_interrupt,
            irq_entry,
            _local: core::marker::PhantomData,
        }
    }

    #[inline(always)]
    pub fn is_outermost(&self) -> bool {
        !self.was_in_interrupt
    }
}

impl Drop for InterruptGuard {
    fn drop(&mut self) {
        if self.was_in_interrupt || self.irq_entry {
        platform::leave_interrupt(self.was_in_interrupt);
            return;
        }
        platform::leave_interrupt(self.was_in_interrupt);
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
        let cpu = platform::current_percpu();
        if cpu.soft_irq_queue.is_empty()
            && !cpu.timer_reschedule_pending.load(Ordering::Relaxed)
            && !cpu.yield_reschedule_pending.load(Ordering::Relaxed)
            && !cpu.local_schedule_pending.load(Ordering::Relaxed)
        {
            return;
        }
        let enabled = platform::interrupts_enabled();
        platform::with_interrupts_disabled(|| {
            let cpu = platform::current_percpu();
            let direct = enabled && cpu.active_exception_fpu.load(Ordering::Relaxed) == 0;
            if direct && !cpu.soft_irq_queue.is_empty() {
                drain_softirqs();
            }
            if direct
                && cpu.local_schedule_pending.load(Ordering::Relaxed)
                && !crate::scheduling::scheduler::scheduler()
                    .cpu_is_idle(platform::current_cpu_id())
            {
                cpu.local_schedule_pending.store(false, Ordering::Relaxed);
            }
            let reschedule = cpu.timer_reschedule_pending.load(Ordering::Relaxed)
                || cpu.yield_reschedule_pending.load(Ordering::Relaxed)
                || cpu.local_schedule_pending.load(Ordering::Relaxed);
            if !direct
                && (!cpu.soft_irq_queue.is_empty() || reschedule)
                && !cpu.soft_irq_kick_pending.swap(true, Ordering::Relaxed)
            {
                assert!(platform::send_ipi(
                    *cpu.platform_cpu_id.get().unwrap(),
                    platform::scheduler_ipi_vector(),
                ));
            }
            if direct && reschedule {
                crate::scheduling::runtime::runtime::yield_now();
            }
        });
    }
}
