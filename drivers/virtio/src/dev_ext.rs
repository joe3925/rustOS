use alloc::sync::{Arc, Weak};
use kernel_api::device::DeviceObject;
use kernel_api::error::{DriverErrorKind, KernelError, error};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};

use kernel_api::irq::IrqHandle;
use kernel_api::kernel_types::dma::{DmaDeviceHandle, FromDevice, ToDevice};
use kernel_api::kernel_types::io::DiskInfo;
use spin::{Mutex, Once, RwLock};
use core::task::Waker;

use crate::blk::BlkIoSlots;
use kernel_api::completion::CompletionTable;
use kernel_api::pci::PciInterrupts;
use crate::outstanding::{Pending, SlotPool, Submitted};
use crate::virtqueue::Virtqueue;
use crate::pci::VirtioPciCaps;
use crate::CompletionPollPolicy;

pub struct QueueState {
    pub closed: AtomicBool,
    pub polling: AtomicBool,
    pub drain_waker: Mutex<Option<Waker>>,
    pub queue: RwLock<Virtqueue>,
    pub arena: BlkIoSlots,
    pub irq_handle: Once<IrqHandle>,
    pub completion_slots: Arc<CompletionTable<u8>>,
    pub completion_poll: Arc<CompletionPollPolicy>,
    pub read_ops: SlotPool<Pending<FromDevice>>,
    pub write_ops: SlotPool<Pending<ToDevice>>,
    pub submitted_completions: SlotPool<Submitted>,
    pub(crate) used_idx: *const AtomicU16,
    pub last_drained_used_idx: AtomicU16,
}

unsafe impl Send for QueueState {}
unsafe impl Sync for QueueState {}

impl QueueState {
    pub fn wake_drain(&self) {
        let waker = self.drain_waker.lock().take();
        if let Some(waker) = waker { waker.wake(); }
    }

    #[inline]
    pub fn has_pending_used(&self) -> bool {
        let _queue = self.queue.read();
        if self.closed.load(Ordering::Acquire) { return false; }
        let used_idx = unsafe { (*self.used_idx).load(Ordering::Acquire) };
        used_idx != self.last_drained_used_idx.load(Ordering::Acquire)
    }
}

#[repr(C)]
pub struct DevExt {
    pub inner: Mutex<Option<Arc<DevExtInner>>>,
    transition: AtomicBool,
}

pub const CLOSED: usize = 1 << (usize::BITS - 1);

pub struct Transition<'a>(&'a AtomicBool);

impl Drop for Transition<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub struct RequestPermit<'a>(&'a AtomicUsize);

impl Drop for RequestPermit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Active,
    Disconnected,
    Quiesced,
}

pub struct DevExtInner {
    pub dma_device: DmaDeviceHandle,
    pub interrupts: Mutex<Option<PciInterrupts>>,
    pub controller: Arc<DeviceObject>,
    pub operations: AtomicUsize,
    pub transport: Mutex<Transport>,
    pub caps: VirtioPciCaps,
    pub queues: Vec<QueueState>,
    pub rr_counter: AtomicUsize,
    pub capacity: u64,
    pub flush_supported: bool,
    pub read_only: bool,
}

impl DevExtInner {
    pub fn admit(&self) -> Result<RequestPermit<'_>, KernelError> {
        self.operations.try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
            (state < CLOSED - 1).then(|| state + 1)
        }).map_err(|_| error(DriverErrorKind::DeviceRemoving))?;
        Ok(RequestPermit(&self.operations))
    }

    #[inline]
    pub fn select_queue(&self) -> usize {
        let count = self.queues.len();
        if count == 1 {
            return 0;
        }
        let next = self.rr_counter.fetch_add(1, Ordering::Relaxed);
        if count.is_power_of_two() { next & (count - 1) } else { next % count }
    }

    #[inline]
    pub fn get_queue(&self, idx: usize) -> &QueueState {
        &self.queues[idx]
    }
}

#[repr(C)]
pub struct ChildExt {
    pub parent_device: Weak<DeviceObject>,
    pub disk_info: DiskInfo,
}

impl DevExt {
    pub fn transition(&self) -> Result<Transition<'_>, KernelError> {
        self.transition.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| error(DriverErrorKind::DeviceNotReady))?;
        Ok(Transition(&self.transition))
    }

    pub fn inner(&self) -> Option<Arc<DevExtInner>> {
        self.inner.lock().clone()
    }

    pub fn new() -> Self {
        Self {
            inner: Mutex::new(None),
            transition: AtomicBool::new(false),
        }
    }
}
