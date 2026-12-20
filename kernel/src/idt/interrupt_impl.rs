use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use core::future::poll_fn;
use kernel_executor::runtime::{current_task_token, spawn_detached, wake_task};
use kernel_sync::completion::TaskToken;
use kernel_types::device::DeviceObject;
use kernel_types::error::DriverErrorKind;
use kernel_types::pnp::{DeviceErrorHandling, DeviceErrorSource, InterruptFault, InterruptFaultReason};
use crate::drivers::pnp::manager::PNP_MANAGER;
use crate::scheduling::runtime::KernelExecutorPlatform;
use crate::error::error_with_message;
use crate::println;
use crate::executable::program::PROGRAM_MANAGER;
use kernel_types::device::ModuleHandle;
use crate::platform::{
    ActivePlatform, CpuPlatform, InterruptPlatform, MAX_CPUS, current_is_in_interrupt,
    dynamic_vector_range,
};
use crate::scheduling::runtime::yield_now;
use crate::scheduling::scheduler::scheduler;
#[cfg(all(target_arch = "x86_64", feature = "kernel-bench"))]
use crate::scheduling::state::State;
use crate::structs::per_cpu::percpu_by_id;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::future::Future;
use core::marker::PhantomData;
use core::mem::{MaybeUninit, forget, offset_of, size_of};
use core::ops::Deref;
use core::pin::Pin;
use core::ptr::{from_ref, null_mut};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering, compiler_fence};
use core::task::{Context, Poll};
use kernel_types::async_ffi::{AbiFuture, FutureExt};
use kernel_types::irq::{
    AtomicIrqMeta, DropHook, HardwareInterruptId, InterruptTrigger, IrqAction, IrqFrame, IrqHandle, IrqHandleInner,
    IrqHandleRef, IrqHandler, IrqHandlerDescriptor, IrqMeta, IrqRegistrationError, IrqWaitResult,
    MAX_WAITERS_PER_HANDLE, MSI_TARGET_ANY, MSI_TARGET_PLATFORM_CPU, MsiBindError, MsiBinding,
    MsiBindingRequest, MsiTarget, WAITER_CLAIMED,
    WAITER_FREE, WAITER_MAX_TICKET, WAITER_PREPARING, WAITER_SIGNALED, WAITER_WAITING, WaiterSlot,
};
use kernel_types::status::LoadError;
use spin::{Mutex, Once};

pub type InterruptFrame = <ActivePlatform as InterruptPlatform>::InterruptFrame;
pub(crate) type InterruptEntryOptions =
    <ActivePlatform as InterruptPlatform>::InterruptEntryOptions;

const SLOT_CLOSED: usize = 1 << (usize::BITS - 1);
const SLOT_READERS: usize = SLOT_CLOSED - 1;
const NO_VECTOR: usize = usize::MAX;
const NO_SOURCE: usize = usize::MAX;
const MAX_INTERRUPT_IDS: usize = 1024;
enum IrqRoute {
    Detached,
    Local {
        interrupt_id: u32,
        cpu: usize,
    },
    Wired {
        interrupt_id: u32,
        source: HardwareInterruptId,
        cpu: usize,
    },
    Msi {
        vector: u8,
        cpu: usize,
    },
}

struct IrqRegistration {
    route: IrqRoute,
    handler: IrqHandler,
    context: usize,
    exclusive: bool,
    entry_options: InterruptEntryOptions,
}

static BINDING_LIFECYCLE: Mutex<BTreeMap<u32, (u32, InterruptTrigger)>> = Mutex::new(BTreeMap::new());

#[unsafe(no_mangle)]
pub extern "C" fn irq_handle_create(drop_hook: DropHook) -> IrqHandle {
    irq_manager()
        .install_handle(
            IrqRegistration {
                route: IrqRoute::Detached,
                handler: IrqHandler::Hard(dummy_isr),
                context: 0,
                exclusive: false,
                entry_options: InterruptEntryOptions::default(),
            },
            drop_hook,
        )
        .unwrap_or_else(|_| null_handle())
}

#[unsafe(no_mangle)]
pub extern "C" fn irq_handle_set_device(handle: &IrqHandle, device: &Arc<DeviceObject>) -> Result<(), DriverErrorKind> {
    let _dispatch = unsafe { device.acquire_dispatch()? };
    let mut entry = irq_manager().id_map.load(Ordering::Acquire);
    while let Some(current) = unsafe { entry.as_ref() } {
        if current.id.load(Ordering::Acquire) == 0 || current.access.load(Ordering::Acquire) & SLOT_CLOSED != 0 {
            entry = current.next.map_or(null_mut(), |entry| from_ref(entry).cast_mut());
            continue;
        }
        if let Some(registration) = current.try_read() {
            if registration.id == handle.id && registration.generation == handle.generation {
                let owner = registration.device.call_once(|| Arc::downgrade(device));
                if owner.as_ptr() != Arc::as_ptr(device) { return Err(DriverErrorKind::InvalidParameter); }
                if registration.inner.fault.load(Ordering::Acquire) != 0 { wake_fault_worker(); }
                return Ok(());
            }
        }
        entry = current.next.map_or(null_mut(), |entry| from_ref(entry).cast_mut());
    }
    Err(DriverErrorKind::NoSuchDevice)
}

static FAULT_WORKER: Once<TaskToken> = Once::new();
static FAULT_PENDING: AtomicBool = AtomicBool::new(false);
#[cfg_attr(irq_check, irq::context)]
extern "C" fn wake_fault_worker() {
    if !FAULT_PENDING.swap(true, Ordering::AcqRel) && let Some(&token) = FAULT_WORKER.get() {
        wake_task::<KernelExecutorPlatform>(token);
    }
}

fn submit_interrupt_fault(device: &Arc<DeviceObject>, handle: IrqHandle, packed: usize) {
    let reason = match packed & 0xff {
        1 => InterruptFaultReason::WaiterExhausted,
        2 => InterruptFaultReason::InvalidWaiterState,
        3 => InterruptFaultReason::MissingWaker,
        4 => InterruptFaultReason::SignalOverflow,
        _ => InterruptFaultReason::InvalidWaiterSlot,
    };
    let fault = InterruptFault { handle, reason, slot: (packed >> 8).checked_sub(1) };
    let error = error_with_message(DriverErrorKind::DeviceError,
        format_args!("interrupt wait failed: {:?}, handle {:?}, slot {:?}", reason, handle, fault.slot));
    let _ = PNP_MANAGER.submit_device_error(device, error,
        DeviceErrorSource::Interrupt(fault), DeviceErrorHandling::Recover);
}

pub(crate) fn start_fault_worker() {
    spawn_detached::<KernelExecutorPlatform, _>(async {
        FAULT_WORKER.call_once(|| {
            current_task_token::<KernelExecutorPlatform>().expect("IRQ fault worker has no task token")
        });
        loop {
            poll_fn(|_| {
                if FAULT_PENDING.swap(false, Ordering::AcqRel) { Poll::Ready(()) } else { Poll::Pending }
            }).await;
            let mut entry = irq_manager().id_map.load(Ordering::Acquire);
            while let Some(current) = unsafe { entry.as_ref() } {
                if current.id.load(Ordering::Acquire) == 0 || current.access.load(Ordering::Acquire) & SLOT_CLOSED != 0 {
                    entry = current.next.map_or(null_mut(), |entry| from_ref(entry).cast_mut());
                    continue;
                }
                let incident = if let Some(registration) = current.try_read() {
                    let fault = registration.inner.fault.load(Ordering::Acquire);
                    if fault == 0 || registration.fault_reported.load(Ordering::Acquire) { None }
                    else if let Some(device) = registration.device.get().and_then(Weak::upgrade) {
                        registration.fault_reported.store(true, Ordering::Release);
                        Some((device, IrqHandle { id: registration.id, generation: registration.generation }, fault))
                    } else {
                        println!("[IRQ] Unowned interrupt wait failure: handle {}, fault {}", registration.id, fault);
                        None
                    }
                } else { None };
                if let Some((device, handle, fault)) = incident {
                    submit_interrupt_fault(&device, handle, fault);
                }
                entry = current.next.map_or(null_mut(), |entry| from_ref(entry).cast_mut());
            }
        }
    });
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
pub extern "C" fn irq_handle_wait_abi(
    h: &IrqHandle,
    _meta: IrqMeta,
) -> AbiFuture<'static, IrqWaitResult> {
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
        handle.record_fault(InterruptFaultReason::InvalidWaiterSlot, Some(slot_index));
        return Poll::Ready(IrqWaitResult::failed());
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

            if !slot.try_withdraw_waiting() {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        WAITER_CLAIMED => { cx.waker().wake_by_ref(); return Poll::Pending; },

        WAITER_SIGNALED => {
            if let Some(result) = slot.take_signaled() {
                return Poll::Ready(result);
            }

            cx.waker().wake_by_ref();
            return Poll::Pending;
        }

        WAITER_FREE => {
            handle.record_fault(InterruptFaultReason::InvalidWaiterState, Some(slot_index));
            return Poll::Ready(IrqWaitResult::failed());
        },

        WAITER_PREPARING => {}

        _ => {
            handle.record_fault(InterruptFaultReason::InvalidWaiterState, Some(slot_index));
            return Poll::Ready(IrqWaitResult::failed());
        },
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
        let this = self.get_mut();

        let Some(poll) = irq_manager().with_handle(this.handle, |handle| {
            if handle.fault.load(Ordering::Acquire) != 0 {
                return Poll::Ready(IrqWaitResult::failed());
            }
            if handle.is_closed() {
                return Poll::Ready(IrqWaitResult::closed());
            }

            let slot = match this.slot {
                Some(slot) => slot,
                None => {
                    if let Some(result) = try_consume_pending(handle) {
                        return Poll::Ready(result);
                    }
                    let Some(slot) = alloc_waiter_slot(handle) else {
                        handle.record_fault(InterruptFaultReason::WaiterExhausted, None);
                        return Poll::Ready(IrqWaitResult::failed());
                    };
                    this.slot = Some(slot);
                    slot
                }
            };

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
    handler: IrqHandlerDescriptor,
    ctx: usize,
    owner_cpu: usize,
    inner: Box<IrqHandleInner>,
    modules: Vec<ModuleHandle>,
    device: Once<Weak<DeviceObject>>,
    fault_reported: AtomicBool,
    #[cfg(all(target_arch = "x86_64", feature = "kernel-bench"))]
    before_dispatch: Option<unsafe extern "C" fn(*mut State)>,
}

extern "C" fn dummy_isr(_: u32, _: u32, _: &mut IrqFrame, _: IrqHandleRef<'_>, _: usize) -> bool {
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
            single: AtomicPtr::new(null_mut()),
            local: AtomicPtr::new(null_mut()),
            head: AtomicPtr::new(null_mut()),
            tail: AtomicPtr::new(null_mut()),
            users: AtomicUsize::new(0),
            owner_cpu: AtomicUsize::new(usize::MAX),
        }
    }

    fn refresh_single(&self) {
        let mut entry = self.head.load(Ordering::Relaxed);
        let mut single: *mut IdMapEntry = null_mut();
        while let Some(current) = unsafe { entry.as_ref() } {
            if current.access.load(Ordering::Acquire) & SLOT_CLOSED == 0 {
                if !single.is_null() {
                    self.single.store(null_mut(), Ordering::Release);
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
    registration: UnsafeCell<MaybeUninit<IrqReg>>,
    soft_pending: UnsafeCell<SoftPending>,
}

pub(crate) const IRQ_VECTOR_SIZE: usize = size_of::<VectorSlot>();
pub(crate) const IRQ_VECTOR_SINGLE_OFF: usize = offset_of!(VectorSlot, single);
pub(crate) const IRQ_VECTOR_LOCAL_OFF: usize = offset_of!(VectorSlot, local);
pub(crate) const IRQ_ACCESS_OFF: usize = offset_of!(IdMapEntry, access);
pub(crate) const IRQ_VECTOR_OFF: usize = offset_of!(IdMapEntry, vector);
const IRQ_REGISTRATION_OFF: usize = offset_of!(IdMapEntry, registration);
const IRQ_DESCRIPTOR_OFF: usize = IRQ_REGISTRATION_OFF + offset_of!(IrqReg, handler);
pub(crate) const IRQ_KIND_OFF: usize = IRQ_DESCRIPTOR_OFF + offset_of!(IrqHandlerDescriptor, kind);
pub(crate) const IRQ_HARD_OFF: usize = IRQ_DESCRIPTOR_OFF + offset_of!(IrqHandlerDescriptor, hard);
pub(crate) const IRQ_TOP_OFF: usize = IRQ_DESCRIPTOR_OFF + offset_of!(IrqHandlerDescriptor, top);
pub(crate) const IRQ_CONTEXT_OFF: usize = IRQ_REGISTRATION_OFF + offset_of!(IrqReg, ctx);
pub(crate) const IRQ_INNER_OFF: usize = IRQ_REGISTRATION_OFF + offset_of!(IrqReg, inner);
#[cfg(all(target_arch = "x86_64", feature = "kernel-bench"))]
pub(crate) const IRQ_BEFORE_DISPATCH_OFF: usize =
    IRQ_REGISTRATION_OFF + offset_of!(IrqReg, before_dispatch);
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

pub(crate) const SOFT_IRQ_QUEUE_HEAD_OFF: usize = offset_of!(SoftIrqQueue, head);

impl SoftIrqQueue {
    pub(crate) const fn new() -> Self {
        Self {
            head: AtomicPtr::new(null_mut()),
            tail: AtomicPtr::new(null_mut()),
        }
    }

    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.head.load(Ordering::Relaxed).is_null()
    }

    unsafe fn push_back(&self, entry: *mut IdMapEntry) {
        unsafe { (*(*entry).soft_pending.get()).next = null_mut() };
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

pub struct IrqManager {
    id_map: AtomicPtr<IdMapEntry>,
    entries: Mutex<Vec<&'static IdMapEntry>>,
    next_id: AtomicUsize,
}

impl IrqManager {
    fn new() -> Self {
        Self {
            id_map: AtomicPtr::new(null_mut()),
            entries: Mutex::new(Vec::new()),
            next_id: AtomicUsize::new(1),
        }
    }

    fn install_handle(
        &self,
        request: IrqRegistration,
        drop_hook: DropHook,
    ) -> Result<IrqHandle, IrqRegistrationError> {
        assert!(!current_is_in_interrupt());
        let IrqRegistration {
            route,
            handler,
            context: ctx,
            exclusive,
            entry_options: _entry_options,
        } = request;
        let (vector, source, mut owner_cpu, cpu_local) = match route {
            IrqRoute::Detached => (NO_VECTOR, NO_SOURCE, usize::MAX, false),
            IrqRoute::Local { interrupt_id, cpu } if cpu < MAX_CPUS => {
                (interrupt_id as usize, NO_SOURCE, cpu, true)
            }
            IrqRoute::Wired {
                interrupt_id,
                source,
                cpu,
            } if cpu < MAX_CPUS => (interrupt_id as usize, source.0 as usize, cpu, false),
            IrqRoute::Msi { vector, cpu } if cpu < MAX_CPUS => {
                (vector as usize, NO_SOURCE, cpu, false)
            }
            _ => return Err(IrqRegistrationError::InvalidCpu),
        };
        let descriptor = handler.descriptor();
        let hook = drop_hook.func as usize;
        let addresses = [descriptor.hard.map(|callback| callback as usize).unwrap_or(0),
            descriptor.top.map(|callback| callback as usize).unwrap_or(0),
            descriptor.soft.map(|callback| callback as usize).unwrap_or(0), hook];
        let modules = if let Some(program) = PROGRAM_MANAGER.get(0) {
            program.read().retain_code(&addresses).map_err(|error| match error {
                LoadError::NoMemory => IrqRegistrationError::NoMemory,
                LoadError::UnloadPinned => IrqRegistrationError::HandlerUnloading,
                _ => IrqRegistrationError::UnknownHandler,
            })?
        } else { Vec::new() };
        let mut storage = Box::<IrqHandleInner>::try_new_uninit()
            .map_err(|_| IrqRegistrationError::NoMemory)?;
        let inner = unsafe {
            let ptr = storage.as_mut_ptr();
            (&raw mut (*ptr).fault).write(AtomicUsize::new(0));
            (&raw mut (*ptr).fault_notify).write(wake_fault_worker);
            (&raw mut (*ptr).drop_hook).write(Mutex::new(Some(drop_hook)));
            (&raw mut (*ptr).closed).write(AtomicBool::new(false));
            (&raw mut (*ptr).user_ctx).write(AtomicUsize::new(0));
            (&raw mut (*ptr).pending_signals).write(AtomicUsize::new(0));
            (&raw mut (*ptr).signal_phase).write(AtomicUsize::new(0));
            (&raw mut (*ptr).signal_active).write(AtomicUsize::new(0));
            (&raw mut (*ptr).waiter_ticket).write(AtomicUsize::new(0));
            (&raw mut (*ptr).last_meta).write(AtomicIrqMeta::new());
            let waiters = (&raw mut (*ptr).waiters).cast::<WaiterSlot>();
            for index in 0..MAX_WAITERS_PER_HANDLE {
                waiters.add(index).write(WaiterSlot::new());
            }
            storage.assume_init()
        };
        let mut entries = self.entries.lock();
        let slot = if vector == NO_VECTOR {
            None
        } else {
            let slot = IRQ_VECTORS.get(vector).ok_or(IrqRegistrationError::InvalidVector)?;
            if cpu_local {
                if !slot.head.load(Ordering::Relaxed).is_null() {
                    return Err(IrqRegistrationError::VectorInUse);
                }
                let mut local = slot.local.load(Ordering::Relaxed);
                if local.is_null() {
                    let heads: Box<[_]> =
                        (0..MAX_CPUS).map(|_| AtomicPtr::new(null_mut())).collect();
                    local = Box::leak(heads).as_mut_ptr();
                    slot.local.store(local, Ordering::Release);
                }
                if !unsafe { &*local.add(owner_cpu) }
                    .load(Ordering::Relaxed)
                    .is_null()
                {
                    return Err(IrqRegistrationError::VectorInUse);
                }
            } else {
                if !slot.local.load(Ordering::Relaxed).is_null()
                    || (exclusive && slot.users.load(Ordering::Relaxed) != 0)
                {
                    return Err(IrqRegistrationError::VectorInUse);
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
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| IrqRegistrationError::HandleIdExhausted)?;
        let handle = IrqHandle { id, generation: id };
        let local_cpu = cpu_local.then_some(owner_cpu);
        let entry = if let Some(entry) = entries.iter().copied().find(|entry| {
            entry.vector == vector
                && entry.local_cpu == local_cpu
                && entry.id.load(Ordering::Acquire) == 0
        }) {
            entry
        } else {
            entries.try_reserve(1).map_err(|_| IrqRegistrationError::NoMemory)?;
            let entry = Box::try_new(IdMapEntry {
                access: AtomicUsize::new(SLOT_CLOSED),
                id: AtomicUsize::new(0),
                vector,
                local_cpu,
                next: unsafe { self.id_map.load(Ordering::Acquire).as_ref() },
                vector_next: AtomicPtr::new(null_mut()),
                registration: UnsafeCell::new(MaybeUninit::uninit()),
                soft_pending: UnsafeCell::new(SoftPending {
                    state: SoftState::Idle,
                    count: 0,
                    next: null_mut(),
                }),
            }).map_err(|_| IrqRegistrationError::NoMemory)?;
            let entry: &'static IdMapEntry = Box::leak(entry);
            entries.push(entry);
            let address = from_ref(entry).cast_mut();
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
        if let Some(slot) = slot {
            slot.single.store(null_mut(), Ordering::Release);
        }
        unsafe {
            (*entry.registration.get()).write(IrqReg {
                id,
                generation: id,
                source,
                handler: handler.descriptor(),
                ctx,
                owner_cpu,
                inner,
                modules,
                device: Once::new(),
                fault_reported: AtomicBool::new(false),
                #[cfg(all(target_arch = "x86_64", feature = "kernel-bench"))]
                before_dispatch: _entry_options.before_dispatch,
            });
            *entry.soft_pending.get() = SoftPending {
                state: SoftState::Idle,
                count: 0,
                next: null_mut(),
            };
        }
        entry.id.store(id, Ordering::Release);
        entry.access.fetch_and(SLOT_READERS, Ordering::Release);
        if let Some(slot) = slot {
            if cpu_local {
                unsafe { &*slot.local.load(Ordering::Relaxed).add(owner_cpu) }
                    .store(from_ref(entry).cast_mut(), Ordering::Release);
            } else {
                slot.refresh_single();
            }
            slot.users.fetch_add(1, Ordering::Release);
        }
        Ok(handle)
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
        assert!(!current_is_in_interrupt());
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
                while entry.id.load(Ordering::Acquire) == handle.id {
                    assert!(
                        ActivePlatform::interrupts_enabled(),
                        "IRQ unregister cannot wait with interrupts disabled"
                    );
                    yield_now();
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
        if let Some(owner_cpu) = owner_cpu
            && entry.access.load(Ordering::Acquire) & SLOT_READERS != 0
        {
            assert!(
                ActivePlatform::interrupts_enabled(),
                "IRQ unregister cannot wait with interrupts disabled"
            );
            let owner = percpu_by_id(owner_cpu).unwrap();
            assert!(ActivePlatform::send_ipi(
                *owner.platform_cpu_id.get().unwrap(),
                ActivePlatform::scheduler_ipi_vector(),
            ));
        }
        while entry.access.load(Ordering::Acquire) & SLOT_READERS != 0 {
            assert!(
                ActivePlatform::interrupts_enabled(),
                "IRQ unregister cannot wait with interrupts disabled"
            );
            yield_now();
        }
        let mut lifecycle = BINDING_LIFECYCLE.lock();
        let registration = unsafe { (*entry.registration.get()).assume_init_read() };
        if entry.vector != NO_VECTOR {
            let slot = &IRQ_VECTORS[entry.vector];
            if slot.users.fetch_sub(1, Ordering::AcqRel) == 1 && registration.source != NO_SOURCE {
                let source = HardwareInterruptId(registration.source as u32);
                if lifecycle.get(&source.0).is_some_and(|&(id, _)| id as usize == entry.vector) {
                    lifecycle.remove(&source.0);
                    ActivePlatform::unbind_wired_interrupt(source);
                }
            }
        }
        registration.inner.close();
        let fault = registration.inner.fault.load(Ordering::Acquire);
        let fault_owner = if fault != 0 && !registration.fault_reported.swap(true, Ordering::AcqRel) {
            registration.device.get().and_then(Weak::upgrade)
        } else { None };
        let hook = registration.inner.drop_hook.lock().take();
        if let Some(hook) = hook {
            hook.invoke();
        }
        drop(registration);
        let _entries = self.entries.lock();
        entry.id.store(0, Ordering::Release);
        drop(_entries);
        drop(lifecycle);
        if let Some(device) = fault_owner { submit_interrupt_fault(&device, handle, fault); }
    }
}

static IRQ_MANAGER: Once<IrqManager> = Once::new();

pub(crate) fn register_local_interrupt(
    interrupt_id: u32,
    handler: IrqHandler,
    options: InterruptEntryOptions,
) {
    assert!(!ActivePlatform::interrupts_enabled());
    ActivePlatform::configure_local_interrupt_entry(interrupt_id, &options);
    irq_manager()
        .install_handle(
            IrqRegistration {
                route: IrqRoute::Local {
                    interrupt_id,
                    cpu: ActivePlatform::current_cpu_id(),
                },
                handler,
                context: 0,
                exclusive: true,
                entry_options: options,
            },
            DropHook::new(dummy_drop, 0),
        )
        .expect("cannot register local interrupt");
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
        ActivePlatform::unbind_msi(vector);
    }
}

fn register_vector(
    handler: IrqHandler,
    ctx: usize,
    source: Option<HardwareInterruptId>,
    cpu: usize,
) -> Result<(u8, IrqHandle), IrqRegistrationError> {
    let vector = dynamic_vector_range().find(|&vector| {
        ActivePlatform::is_dynamic_vector(vector)
            && IRQ_VECTORS[vector as usize].users.load(Ordering::Acquire) == 0
    }).ok_or(IrqRegistrationError::NoFreeVector)?;
    let (route, hook) = match source {
        Some(source) => (
            IrqRoute::Wired { interrupt_id: vector as u32, source, cpu },
            DropHook::new(dummy_drop, 0),
        ),
        None => (IrqRoute::Msi { vector, cpu }, DropHook::new(msi_drop, vector as usize)),
    };
    let handle = irq_manager().install_handle(
        IrqRegistration {
            route,
            handler,
            context: ctx,
            exclusive: true,
            entry_options: InterruptEntryOptions::default(),
        },
        hook,
    )?;
    Ok((vector, handle))
}

pub fn bind_wired_interrupt(
    source: HardwareInterruptId,
    trigger: InterruptTrigger,
    descriptor: &IrqHandlerDescriptor,
    ctx: usize,
) -> IrqHandle {
    assert!(!current_is_in_interrupt());
    let Some(handler) = descriptor.handler() else {
        return null_handle();
    };
    if matches!(handler, IrqHandler::Soft(_)) {
        return null_handle();
    }
    let mut lifecycle = BINDING_LIFECYCLE.lock();
    let assigned = lifecycle.get(&source.0).copied();
    if assigned.is_some_and(|(_, active)| active != trigger) {
        return null_handle();
    }
    let vector = assigned.map(|(id, _)| id).or_else(|| ActivePlatform::wired_interrupt_id(source));
    let mut owner_cpu = ActivePlatform::current_cpu_id();
    if let Some(interrupt_id) = vector {
        let Some(slot) = IRQ_VECTORS.get(interrupt_id as usize) else {
            return null_handle();
        };
        if slot.users.load(Ordering::Acquire) != 0 {
            if assigned.is_none() { return null_handle(); }
            owner_cpu = slot.owner_cpu.load(Ordering::Relaxed);
        }
    }
    let Some(owner) = percpu_by_id(owner_cpu) else {
        return null_handle();
    };
    #[cfg(target_arch = "x86_64")]
    if !matches!(handler, IrqHandler::Hard(_))
        && owner.soft_irq_stack_top.load(Ordering::Acquire) == 0
    {
        return null_handle();
    }
    let target = *owner.platform_cpu_id.get().unwrap();
    let (interrupt_id, handle) = if let Some(interrupt_id) = vector {
        let Ok(handle) = irq_manager().install_handle(
            IrqRegistration {
                route: IrqRoute::Wired {
                    interrupt_id,
                    source,
                    cpu: owner_cpu,
                },
                handler,
                context: ctx,
                exclusive: false,
                entry_options: InterruptEntryOptions::default(),
            },
            DropHook::new(dummy_drop, 0),
        ) else {
            return null_handle();
        };
        (interrupt_id, handle)
    } else {
        let Ok((vector, handle)) = register_vector(handler, ctx, Some(source), owner_cpu) else {
            return null_handle();
        };
        (u32::from(vector), handle)
    };
    if assigned.is_none() {
        if !ActivePlatform::bind_wired_interrupt(source, trigger, interrupt_id, target) {
            drop(lifecycle);
            irq_manager().unregister_handle(handle);
            return null_handle();
        }
        lifecycle.insert(source.0, (interrupt_id, trigger));
    }
    handle
}

pub fn bind_msi_interrupt(
    request: &MsiBindingRequest,
    descriptor: &IrqHandlerDescriptor,
    ctx: usize,
) -> Result<MsiBinding, MsiBindError> {
    if current_is_in_interrupt() {
        return Err(MsiBindError::InterruptContext);
    }
    let handler = descriptor.handler().ok_or(MsiBindError::InvalidHandler)?;
    let target = match request.target.mode {
        MSI_TARGET_ANY => ActivePlatform::current_platform_cpu_id(),
        MSI_TARGET_PLATFORM_CPU => request.target.platform_cpu_id,
        _ => return Err(MsiBindError::InvalidTargetMode),
    };
    let owner = (0..MAX_CPUS)
        .filter_map(percpu_by_id)
        .find(|cpu| cpu.platform_cpu_id.get().copied() == Some(target))
        .ok_or(MsiBindError::UnknownCpu)?;
    #[cfg(target_arch = "x86_64")]
    if !matches!(handler, IrqHandler::Hard(_))
        && owner.soft_irq_stack_top.load(Ordering::Acquire) == 0
    {
        return Err(MsiBindError::SoftIrqStackUnavailable);
    }
    let request = MsiBindingRequest {
        target: MsiTarget::platform_cpu(target),
        ..*request
    };
    let lifecycle = BINDING_LIFECYCLE.lock();
    let (vector, handle) = register_vector(handler, ctx, None, owner.cpu_id as usize)
        .map_err(MsiBindError::Registration)?;
    match ActivePlatform::bind_msi(&request, vector) {
        Ok(message) => Ok(MsiBinding { handle, message }),
        Err(error) => {
            drop(lifecycle);
            irq_manager().unregister_handle(handle);
            Err(error)
        }
    }
}

pub fn irq_dispatch(interrupt_id: u32, frame: &mut InterruptFrame) {
    let cpu = ActivePlatform::current_cpu_id() as u32;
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
                            IrqHandleRef::new(&registration.inner),
                            registration.ctx,
                        ) {
                            IrqAction::Handled
                        } else {
                            IrqAction::NotMine
                        }
                    }
                    2 => IrqAction::RunSoft,
                    3 => registration.handler.top.unwrap()(
                        interrupt_id,
                        cpu,
                        frame,
                        IrqHandleRef::new(&registration.inner),
                        registration.ctx,
                    ),
                    _ => unreachable!(),
                };
            }
            if action == IrqAction::RunSoft {
                forget(registration);
                unsafe { queue_softirq(entry) };
            }
            if action != IrqAction::NotMine && slot.users.load(Ordering::Acquire) == 1 {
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
    assert!(!ActivePlatform::interrupts_enabled());
    let current = unsafe { &*entry };
    let registration = IrqReadGuard { entry: current };
    assert_eq!(registration.owner_cpu, ActivePlatform::current_cpu_id());
    let pending = unsafe { &mut *current.soft_pending.get() };
    let Some(count) = pending.count.checked_add(1) else {
        if registration.inner.try_record_fault(InterruptFaultReason::SignalOverflow, None) {
            wake_fault_worker();
        }
        return;
    };
    pending.count = count;
    if pending.state == SoftState::Idle {
        pending.state = SoftState::Queued;
        unsafe { ActivePlatform::current_percpu().soft_irq_queue.push_back(entry) };
        forget(registration);
    }
}

#[cfg_attr(irq_check, irq::context)]
#[unsafe(no_mangle)]
pub(crate) extern "C" fn softirq_eligible() -> bool {
    let cpu = ActivePlatform::current_percpu();
    cpu.irq_depth.load(Ordering::Relaxed) <= 1
        && !current_is_in_interrupt()
        && !cpu.soft_irq_active.load(Ordering::Relaxed)
        && !cpu.soft_irq_queue.is_empty()
}

#[cfg_attr(irq_check, irq::context)]
pub(crate) extern "C" fn drain_softirqs() {
    assert!(!ActivePlatform::interrupts_enabled());
    if !softirq_eligible() {
        return;
    }
    let cpu = ActivePlatform::current_percpu();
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
                queue.tail.store(null_mut(), Ordering::Relaxed);
            }
            pending.next = null_mut();
            pending.state = SoftState::Running;
            let count = pending.count.min(u32::MAX as u64) as u32;
            pending.count -= count as u64;
            count
        };
        let registration = IrqReadGuard { entry };
        ActivePlatform::enable_interrupts();
        if entry.access.load(Ordering::Acquire) & SLOT_CLOSED == 0 {
            let callback = registration.handler.soft.unwrap();
            let handle = IrqHandleRef::new(&registration.inner);
            let ctx = registration.ctx;
            let owner_cpu = registration.owner_cpu as u32;
            assert_ne!(count, 0);
            #[allow(unused_unsafe)]
            #[cfg_attr(irq_check, irq::trusted(unsafe))]
            unsafe {
                callback(entry.vector as u32, owner_cpu, count, handle, ctx);
            }
        }
        ActivePlatform::disable_interrupts();
        let pending = unsafe { &mut *entry.soft_pending.get() };
        if entry.access.load(Ordering::Acquire) & SLOT_CLOSED != 0 {
            pending.count = 0;
        }
        if pending.count == 0 {
            pending.state = SoftState::Idle;
        } else {
            pending.state = SoftState::Queued;
            unsafe { queue.push_back(address) };
            forget(registration);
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

pub fn irq_borrowed_signal(handle: IrqHandleRef<'_>, meta: IrqMeta) {
    handle.signal_one(meta);
}

pub fn irq_borrowed_ensure_signal(handle: IrqHandleRef<'_>, meta: IrqMeta) {
    handle.ensure_signal_exactly_one(meta);
}

pub fn irq_borrowed_signal_n(handle: IrqHandleRef<'_>, meta: IrqMeta, n: u32) {
    handle.signal_n(meta, n);
}

pub fn irq_borrowed_signal_all(handle: IrqHandleRef<'_>, meta: IrqMeta) {
    handle.signal_all(meta);
}

pub struct InterruptGuard {
    was_in_interrupt: bool,
    irq_entry: bool,
    _local: PhantomData<*mut ()>,
}

impl InterruptGuard {
    pub(crate) fn for_irq() -> Self {
        let context = &ActivePlatform::current_percpu().is_in_interrupt;
        let was_in_interrupt = context.load(Ordering::Acquire);
        context.store(true, Ordering::Release);
        Self {
            was_in_interrupt,
            irq_entry: true,
            _local: PhantomData,
        }
    }

    pub fn new() -> Self {
        let was_in_interrupt = ActivePlatform::enter_interrupt();
        let irq_entry = ActivePlatform::current_percpu().irq_depth.load(Ordering::Relaxed) != 0;
        InterruptGuard {
            was_in_interrupt,
            irq_entry,
            _local: PhantomData,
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
            ActivePlatform::leave_interrupt(self.was_in_interrupt);
            return;
        }
        ActivePlatform::leave_interrupt(self.was_in_interrupt);
        compiler_fence(Ordering::SeqCst);
        let cpu = ActivePlatform::current_percpu();
        if cpu.soft_irq_queue.is_empty()
            && !cpu.timer_reschedule_pending.load(Ordering::Relaxed)
            && !cpu.yield_reschedule_pending.load(Ordering::Relaxed)
            && !cpu.local_schedule_pending.load(Ordering::Relaxed)
        {
            return;
        }
        let enabled = ActivePlatform::interrupts_enabled();
        ActivePlatform::with_interrupts_disabled(|| {
            let cpu = ActivePlatform::current_percpu();
            let direct = enabled && cpu.active_exception_fpu.load(Ordering::Relaxed) == 0;
            if direct && !cpu.soft_irq_queue.is_empty() {
                drain_softirqs();
            }
            if direct
                && cpu.local_schedule_pending.load(Ordering::Relaxed)
                && !scheduler().cpu_is_idle(ActivePlatform::current_cpu_id())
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
                assert!(ActivePlatform::send_ipi(
                    *cpu.platform_cpu_id.get().unwrap(),
                    ActivePlatform::scheduler_ipi_vector(),
                ));
            }
            if direct && reschedule {
                #[allow(unused_unsafe)]
                #[cfg_attr(irq_check, irq::unreachable(unsafe))]
                unsafe {
                    yield_now();
                }
            }
        });
    }
}
