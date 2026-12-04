use core::cell::UnsafeCell;
use core::fmt::{Debug, Formatter, Result};
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::Waker;
use crate::dma::DmaDeviceHandle;
use spin::Mutex;

pub type IrqContextQuery = extern "C" fn() -> bool;

pub const MSI_REQUESTER_NONE: u32 = 0;
pub const MSI_REQUESTER_PCI: u32 = 1;

pub const MSI_TARGET_ANY: u32 = 0;
pub const MSI_TARGET_PLATFORM_CPU: u32 = 1;

pub const MSI_KIND_MSI: u32 = 0;
pub const MSI_KIND_MSIX: u32 = 1;

pub type PlatformCpuId = u32;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HardwareInterruptId(pub u32);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsiRequester {
    pub kind: u32,
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub reserved0: u8,
    pub requester_id: u16,
}

impl MsiRequester {
    pub const fn none() -> Self {
        Self {
            kind: MSI_REQUESTER_NONE,
            segment: 0,
            bus: 0,
            device: 0,
            function: 0,
            reserved0: 0,
            requester_id: 0,
        }
    }

    pub const fn pci(segment: u16, bus: u8, device: u8, function: u8) -> Self {
        Self {
            kind: MSI_REQUESTER_PCI,
            segment,
            bus,
            device,
            function,
            reserved0: 0,
            requester_id: ((bus as u16) << 8) | ((device as u16) << 3) | function as u16,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsiTarget {
    pub mode: u32,
    pub platform_cpu_id: PlatformCpuId,
}

impl MsiTarget {
    pub const fn any() -> Self {
        Self {
            mode: MSI_TARGET_ANY,
            platform_cpu_id: 0,
        }
    }

    pub const fn platform_cpu(platform_cpu_id: PlatformCpuId) -> Self {
        Self {
            mode: MSI_TARGET_PLATFORM_CPU,
            platform_cpu_id,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsiMessage {
    pub address: u64,
    pub data: u32,
    pub reserved0: u32,
}

impl MsiMessage {
    pub const fn new(address: u64, data: u32) -> Self {
        Self {
            address,
            data,
            reserved0: 0,
        }
    }

    pub const fn address_lo(self) -> u32 {
        self.address as u32
    }

    pub const fn address_hi(self) -> u32 {
        (self.address >> 32) as u32
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, kernel_macros::RequestPayload)]
pub struct MsiRequest {
    pub target: MsiTarget,
    pub table_index: u16,
    pub reserved0: u16,
    pub kind: u32,
    pub flags: u32,
}

impl MsiRequest {
    pub const fn new(target: MsiTarget, kind: u32, table_index: u16) -> Self {
        Self {
            target,
            table_index,
            reserved0: 0,
            kind,
            flags: 0,
        }
    }

    pub const fn pci_msix(target: MsiTarget, table_index: u16) -> Self {
        Self::new(target, MSI_KIND_MSIX, table_index)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, kernel_macros::RequestPayload)]
pub struct MsiBindingRequest {
    pub requester: MsiRequester,
    pub target: MsiTarget,
    pub device: Option<DmaDeviceHandle>,
    pub table_index: u16,
    pub reserved0: u16,
    pub kind: u32,
    pub flags: u32,
}

impl MsiBindingRequest {
    pub const fn new(
        request: MsiRequest,
        requester: MsiRequester,
        device: Option<DmaDeviceHandle>,
    ) -> Self {
        Self {
            requester,
            target: request.target,
            device,
            table_index: request.table_index,
            reserved0: request.reserved0,
            kind: request.kind,
            flags: request.flags,
        }
    }

    pub const fn from_pci(
        request: MsiRequest,
        requester: MsiRequester,
        device: DmaDeviceHandle,
    ) -> Self {
        Self::new(request, requester, Some(device))
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiBinding {
    pub handle: IrqHandle,
    pub message: MsiMessage,
}

static IRQ_CONTEXT_QUERY: AtomicUsize = AtomicUsize::new(0);
pub fn set_irq_context_query(query: IrqContextQuery) {
    IRQ_CONTEXT_QUERY.store(query as usize, Ordering::Release);
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqHandle {
    pub id: usize,
    pub generation: usize,
}

impl IrqHandle {
    pub const fn null() -> Self {
        Self {
            id: 0,
            generation: 0,
        }
    }

    pub const fn is_null(self) -> bool {
        self.id == 0
    }
}

pub type IrqBorrowedHandle = *const IrqHandleInner;

#[repr(C)]
pub struct IrqFrame {
    _private: [usize; 0],
}

pub type IrqIsrFn = extern "C" fn(
    interrupt_id: u32,
    cpu: u32,
    frame: &mut IrqFrame,
    handle: IrqBorrowedHandle,
    ctx: usize,
) -> bool;

#[derive(Clone, Copy)]
pub enum IrqHandler {
    Hard(IrqIsrFn),
    Soft(IrqSoftFn),
    Split { hard: IrqTopFn, soft: IrqSoftFn },
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IrqAction {
    NotMine,
    Handled,
    RunSoft,
}

pub type IrqTopFn = extern "C" fn(
    interrupt_id: u32,
    cpu: u32,
    frame: &mut IrqFrame,
    handle: IrqBorrowedHandle,
    ctx: usize,
) -> IrqAction;

pub type IrqSoftFn = extern "C" fn(
    interrupt_id: u32,
    cpu: u32,
    count: u32,
    handle: IrqBorrowedHandle,
    ctx: usize,
);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IrqHandlerDescriptor {
    pub kind: u32,
    pub hard: Option<IrqIsrFn>,
    pub top: Option<IrqTopFn>,
    pub soft: Option<IrqSoftFn>,
}

impl IrqHandler {
    pub fn descriptor(self) -> IrqHandlerDescriptor {
        match self {
            Self::Hard(hard) => IrqHandlerDescriptor {
                kind: 1,
                hard: Some(hard),
                top: None,
                soft: None,
            },
            Self::Soft(soft) => IrqHandlerDescriptor {
                kind: 2,
                hard: None,
                top: None,
                soft: Some(soft),
            },
            Self::Split { hard, soft } => IrqHandlerDescriptor {
                kind: 3,
                hard: None,
                top: Some(hard),
                soft: Some(soft),
            },
        }
    }
}

impl IrqHandlerDescriptor {
    pub fn handler(self) -> Option<IrqHandler> {
        match (self.kind, self.hard, self.top, self.soft) {
            (1, Some(hard), None, None) => Some(IrqHandler::Hard(hard)),
            (2, None, None, Some(soft)) => Some(IrqHandler::Soft(soft)),
            (3, None, Some(hard), Some(soft)) => Some(IrqHandler::Split { hard, soft }),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IrqMeta {
    pub tag: u64,
    pub data: [u64; 3],
}

impl IrqMeta {
    pub const fn new() -> Self {
        Self {
            tag: 0,
            data: [0; 3],
        }
    }

    pub const fn with_tag(tag: u64) -> Self {
        Self { tag, data: [0; 3] }
    }

    pub const fn with_data(tag: u64, d0: u64) -> Self {
        Self {
            tag,
            data: [d0, 0, 0],
        }
    }

    pub const fn with_data3(tag: u64, d0: u64, d1: u64, d2: u64) -> Self {
        Self {
            tag,
            data: [d0, d1, d2],
        }
    }
}

pub const IRQ_WAIT_OK: u32 = 0;
pub const IRQ_WAIT_CLOSED: u32 = 1;
pub const IRQ_WAIT_NULL: u32 = 2;
pub const IRQ_WAIT_TIMEOUT: u32 = 3;
pub const IRQ_RESCUE_WAKEUP: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct IrqWaitResult {
    pub code: u32,
    pub count: u32,
    pub meta: IrqMeta,
}

impl IrqWaitResult {
    pub const fn ok(meta: IrqMeta) -> Self {
        Self {
            code: IRQ_WAIT_OK,
            count: 1,
            meta,
        }
    }

    pub const fn ok_n(meta: IrqMeta, count: u32) -> Self {
        Self {
            code: IRQ_WAIT_OK,
            count,
            meta,
        }
    }

    pub const fn closed() -> Self {
        Self {
            code: IRQ_WAIT_CLOSED,
            count: 0,
            meta: IrqMeta::new(),
        }
    }

    pub const fn null() -> Self {
        Self {
            code: IRQ_WAIT_NULL,
            count: 0,
            meta: IrqMeta::new(),
        }
    }

    pub const fn timeout() -> Self {
        Self {
            code: IRQ_WAIT_TIMEOUT,
            count: 0,
            meta: IrqMeta::new(),
        }
    }

    pub const fn rescue() -> Self {
        Self {
            code: IRQ_RESCUE_WAKEUP,
            count: 0,
            meta: IrqMeta::new(),
        }
    }

    pub fn is_ok(&self) -> bool {
        self.code == IRQ_WAIT_OK
    }

    pub fn is_closed(&self) -> bool {
        self.code == IRQ_WAIT_CLOSED
    }

    pub fn is_null(&self) -> bool {
        self.code == IRQ_WAIT_NULL
    }

    pub fn is_timeout(&self) -> bool {
        self.code == IRQ_WAIT_TIMEOUT
    }
}

impl Default for IrqWaitResult {
    fn default() -> Self {
        Self::null()
    }
}

#[repr(C)]
pub struct AtomicIrqMeta {
    tag: AtomicU64,
    data0: AtomicU64,
    data1: AtomicU64,
    data2: AtomicU64,
}

impl AtomicIrqMeta {
    pub const fn new() -> Self {
        Self {
            tag: AtomicU64::new(0),
            data0: AtomicU64::new(0),
            data1: AtomicU64::new(0),
            data2: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn store(&self, meta: IrqMeta, order: Ordering) {
        self.data0.store(meta.data[0], Ordering::Relaxed);
        self.data1.store(meta.data[1], Ordering::Relaxed);
        self.data2.store(meta.data[2], Ordering::Relaxed);
        self.tag.store(meta.tag, order);
    }

    #[inline]
    pub fn load(&self, order: Ordering) -> IrqMeta {
        let tag = self.tag.load(order);

        IrqMeta {
            tag,
            data: [
                self.data0.load(Ordering::Relaxed),
                self.data1.load(Ordering::Relaxed),
                self.data2.load(Ordering::Relaxed),
            ],
        }
    }
}

pub const MAX_WAITERS_PER_HANDLE: usize = 128;

pub const WAITER_FREE: usize = 0;
pub const WAITER_PREPARING: usize = 1;
pub const WAITER_WAITING: usize = 2;
pub const WAITER_CLAIMED: usize = 3;
pub const WAITER_SIGNALED: usize = 4;

pub const WAITER_STATE_MASK: usize = 0b111;
pub const WAITER_TICKET_SHIFT: usize = 3;
pub const WAITER_MAX_TICKET: usize = usize::MAX >> WAITER_TICKET_SHIFT;

#[inline]
pub const fn waiter_word(state: usize, ticket: usize) -> usize {
    (ticket << WAITER_TICKET_SHIFT) | state
}

#[inline]
pub const fn waiter_state(word: usize) -> usize {
    word & WAITER_STATE_MASK
}

#[inline]
pub const fn waiter_ticket(word: usize) -> usize {
    word >> WAITER_TICKET_SHIFT
}

#[repr(C)]
pub struct WaiterSlot {
    word: AtomicUsize,
    abandoned: AtomicBool,
    result: UnsafeCell<MaybeUninit<IrqWaitResult>>,
    waker: UnsafeCell<Option<Waker>>,
}

unsafe impl Send for WaiterSlot {}
unsafe impl Sync for WaiterSlot {}

impl WaiterSlot {
    pub const fn new() -> Self {
        Self {
            word: AtomicUsize::new(waiter_word(WAITER_FREE, 0)),
            abandoned: AtomicBool::new(false),
            result: UnsafeCell::new(MaybeUninit::uninit()),
            waker: UnsafeCell::new(None),
        }
    }

    #[inline]
    pub fn state(&self) -> usize {
        waiter_state(self.word.load(Ordering::Acquire))
    }

    #[inline]
    pub fn try_alloc(&self) -> bool {
        self.word
            .compare_exchange(
                waiter_word(WAITER_FREE, 0),
                waiter_word(WAITER_PREPARING, 0),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    #[inline]
    /// # Safety
    /// The caller must exclusively own this slot and ensure no signaler is
    /// concurrently accessing its result or waker storage.
    pub unsafe fn set_preparing(&self) {
        self.word
            .store(waiter_word(WAITER_PREPARING, 0), Ordering::Release);
    }

    #[inline]
    /// # Safety
    /// The caller must have exclusively initialized this slot's waker and the
    /// nonzero ticket must identify the registered wait operation.
    pub unsafe fn publish(&self, ticket: usize) {
        self.word
            .store(waiter_word(WAITER_WAITING, ticket), Ordering::Release);
    }

    #[inline]
    pub fn try_withdraw_waiting(&self) -> bool {
        let word = self.word.load(Ordering::Acquire);

        if waiter_state(word) != WAITER_WAITING {
            return false;
        }

        self.word
            .compare_exchange(
                word,
                waiter_word(WAITER_PREPARING, 0),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    #[inline]
    pub fn try_claim_for_signal(&self) -> Option<usize> {
        let word = self.word.load(Ordering::Acquire);

        if waiter_state(word) != WAITER_WAITING {
            return None;
        }

        let ticket = waiter_ticket(word);

        if ticket == 0 {
            return None;
        }

        self.word
            .compare_exchange(
                word,
                waiter_word(WAITER_CLAIMED, ticket),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()
            .map(waiter_ticket)
    }

    #[inline]
    /// # Safety
    /// The caller must have transitioned this exact ticket from WAITING to
    /// CLAIMED and must be the only signaler completing it.
    pub unsafe fn complete_claimed(&self, ticket: usize, result: IrqWaitResult) -> Option<Waker> {
        unsafe {
            (*self.result.get()).write(result);
        }

        let waker = {
            #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
            unsafe { (*self.waker.get()).clone() }
        };

        self.word
            .store(waiter_word(WAITER_SIGNALED, ticket), Ordering::Release);

        if self.abandoned.swap(false, Ordering::AcqRel) {
            unsafe { self.cleanup_signaled(ticket) };
            #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
            unsafe {
                drop(waker);
            }
            return None;
        }

        waker
    }

    #[inline]
    unsafe fn cleanup_signaled(&self, ticket: usize) {
        if self
            .word
            .compare_exchange(
                waiter_word(WAITER_SIGNALED, ticket),
                waiter_word(WAITER_PREPARING, 0),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return;
        }

        unsafe {
            let _ = (*self.result.get()).assume_init_read();
        }
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe {
            let _ = (*self.waker.get()).take();
        }

        self.word
            .store(waiter_word(WAITER_FREE, 0), Ordering::Release);
    }

    #[inline]
    pub fn take_signaled(&self) -> Option<IrqWaitResult> {
        let word = self.word.load(Ordering::Acquire);

        if waiter_state(word) != WAITER_SIGNALED {
            return None;
        }

        let ticket = waiter_ticket(word);

        if self
            .word
            .compare_exchange(
                word,
                waiter_word(WAITER_PREPARING, 0),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return None;
        }

        let result = unsafe { (*self.result.get()).assume_init_read() };

        unsafe {
            let _ = (*self.waker.get()).take();
        }

        self.word
            .store(waiter_word(WAITER_FREE, 0), Ordering::Release);

        if ticket == 0 {
            return None;
        }

        Some(result)
    }

    #[inline]
    /// # Safety
    /// The caller must exclusively own a PREPARING slot.
    pub unsafe fn set_waker_exclusive(&self, waker: &Waker) {
        unsafe {
            *self.waker.get() = Some(waker.clone());
        }
    }

    #[inline]
    unsafe fn clear_waker_exclusive(&self) {
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe {
            let _ = (*self.waker.get()).take();
        }
    }

    #[inline]
    pub fn cancel(&self) {
        loop {
            let word = self.word.load(Ordering::Acquire);

            match waiter_state(word) {
                WAITER_FREE => return,

                WAITER_PREPARING => {
                    unsafe { self.clear_waker_exclusive() };
                    self.word
                        .store(waiter_word(WAITER_FREE, 0), Ordering::Release);
                    return;
                }

                WAITER_WAITING => {
                    if self
                        .word
                        .compare_exchange(
                            word,
                            waiter_word(WAITER_PREPARING, 0),
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_err()
                    {
                        continue;
                    }

                    unsafe { self.clear_waker_exclusive() };
                    self.word
                        .store(waiter_word(WAITER_FREE, 0), Ordering::Release);
                    return;
                }

                WAITER_CLAIMED => {
                    self.abandoned.store(true, Ordering::Release);

                    let after = self.word.load(Ordering::Acquire);

                    if waiter_state(after) == WAITER_SIGNALED {
                        unsafe { self.cleanup_signaled(waiter_ticket(after)) };
                    }

                    return;
                }

                WAITER_SIGNALED => {
                    self.abandoned.store(true, Ordering::Release);
                    unsafe { self.cleanup_signaled(waiter_ticket(word)) };
                    return;
                }

                _ => return,
            }
        }
    }
}

#[repr(C)]
pub struct IrqHandleInner {
    pub drop_hook: Mutex<Option<DropHook>>,
    pub closed: AtomicBool,
    pub user_ctx: AtomicUsize,

    pub pending_signals: AtomicUsize,
    pub signal_phase: AtomicUsize,
    pub signal_active: AtomicUsize,
    pub waiter_ticket: AtomicUsize,
    pub last_meta: AtomicIrqMeta,
    pub waiters: [WaiterSlot; MAX_WAITERS_PER_HANDLE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DropHook {
    pub func: extern "C" fn(usize),
    pub arg: usize,
}

impl DropHook {
    pub const fn new(func: extern "C" fn(usize), arg: usize) -> Self {
        Self { func, arg }
    }

    pub fn invoke(self) {
        (self.func)(self.arg);
    }
}

impl Debug for DropHook {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        f.debug_struct("DropHook")
            .field("func", &(self.func as usize))
            .field("arg", &self.arg)
            .finish()
    }
}

impl IrqHandleInner {
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }

        self.pending_signals.store(0, Ordering::Release);

        for slot in &self.waiters {
            let Some(ticket) = slot.try_claim_for_signal() else {
                continue;
            };

            if let Some(waker) = unsafe { slot.complete_claimed(ticket, IrqWaitResult::closed()) } {
                waker.wake_by_ref();
            }
        }
    }

    #[inline]
    pub fn signal_one(&self, meta: IrqMeta) {
        let _ = self.signal_n(meta, 1);
    }

    #[inline]
    pub fn ensure_signal_exactly_one(&self, meta: IrqMeta) {
        if self.is_closed() {
            return;
        }

        self.last_meta.store(meta, Ordering::Release);
        self.signal_active.fetch_add(1, Ordering::AcqRel);
        self.signal_phase.fetch_add(1, Ordering::AcqRel);

        for slot in &self.waiters {
            let Some(ticket) = slot.try_claim_for_signal() else {
                continue;
            };

            if let Some(waker) =
                unsafe { slot.complete_claimed(ticket, IrqWaitResult::ok_n(meta, 1)) }
            {
                #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
                unsafe {
                    waker.wake_by_ref();
                    drop(waker);
                }
            }

            self.signal_phase.fetch_add(1, Ordering::AcqRel);
            self.signal_active.fetch_sub(1, Ordering::AcqRel);
            return;
        }

        let _ = self
            .pending_signals
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |pending| {
                if pending == 0 { Some(1) } else { Some(pending) }
            });

        self.signal_phase.fetch_add(1, Ordering::AcqRel);
        self.signal_active.fetch_sub(1, Ordering::AcqRel);
    }

    #[inline]
    pub fn signal_n(&self, meta: IrqMeta, n: usize) -> usize {
        if n == 0 || self.is_closed() {
            return 0;
        }

        self.last_meta.store(meta, Ordering::Release);
        self.signal_active.fetch_add(1, Ordering::AcqRel);
        self.signal_phase.fetch_add(1, Ordering::AcqRel);

        let mut signaled = 0;

        for slot in &self.waiters {
            if signaled == n {
                break;
            }

            let Some(ticket) = slot.try_claim_for_signal() else {
                continue;
            };

            if let Some(waker) =
                unsafe { slot.complete_claimed(ticket, IrqWaitResult::ok_n(meta, 1)) }
            {
                #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
                unsafe {
                    waker.wake_by_ref();
                    drop(waker);
                }
            }

            signaled += 1;
        }

        if signaled < n {
            self.pending_signals
                .fetch_add(n - signaled, Ordering::AcqRel);
        }

        self.signal_phase.fetch_add(1, Ordering::AcqRel);
        self.signal_active.fetch_sub(1, Ordering::AcqRel);
        signaled
    }

    #[inline]
    pub fn signal_all(&self, meta: IrqMeta) -> usize {
        if self.is_closed() {
            return 0;
        }

        self.last_meta.store(meta, Ordering::Release);
        self.signal_active.fetch_add(1, Ordering::AcqRel);
        self.signal_phase.fetch_add(1, Ordering::AcqRel);

        let mut signaled = 0;

        for slot in &self.waiters {
            let Some(ticket) = slot.try_claim_for_signal() else {
                continue;
            };

            if let Some(waker) =
                unsafe { slot.complete_claimed(ticket, IrqWaitResult::ok_n(meta, 1)) }
            {
                #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
                unsafe {
                    waker.wake_by_ref();
                    drop(waker);
                }
            }

            signaled += 1;
        }

        if signaled == 0 {
            self.pending_signals.fetch_add(1, Ordering::AcqRel);
        }

        self.signal_phase.fetch_add(1, Ordering::AcqRel);
        self.signal_active.fetch_sub(1, Ordering::AcqRel);
        signaled
    }

    #[inline]
    pub fn cancel_waiter(&self, slot: usize) {
        if let Some(waiter) = self.waiters.get(slot) {
            waiter.cancel();
        }
    }

    pub fn set_user_ctx(&self, v: usize) {
        self.user_ctx.store(v, Ordering::Release);
    }

    pub fn user_ctx(&self) -> usize {
        self.user_ctx.load(Ordering::Acquire)
    }
}
