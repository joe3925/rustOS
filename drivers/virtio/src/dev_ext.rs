use alloc::sync::{Arc, Weak};
use kernel_api::device::DeviceObject;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};

use kernel_api::irq::IrqHandle;
use kernel_api::kernel_types::dma::{FromDevice, ToDevice};
use kernel_api::kernel_types::io::DiskInfo;
use spin::{Mutex, Once, RwLock};
use core::task::Waker;

use crate::blk::BlkIoSlots;
use crate::completion::CompletionTable;
use crate::outstanding::{PendingOpPool, SubmittedCompletionPool};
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
    pub completion_slots: CompletionTable,
    pub completion_poll: Arc<CompletionPollPolicy>,
    pub read_ops: PendingOpPool<FromDevice>,
    pub write_ops: PendingOpPool<ToDevice>,
    pub submitted_completions: SubmittedCompletionPool,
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
    inner: Once<Arc<DevExtInner>>,
}

pub struct DevExtInner {
    pub caps: VirtioPciCaps,
    pub queues: Vec<QueueState>,
    pub rr_counter: AtomicUsize,
    pub capacity: u64,
    pub flush_supported: bool,
}

impl DevExtInner {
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

unsafe impl Send for DevExt {}
unsafe impl Sync for DevExt {}
unsafe impl Send for DevExtInner {}
unsafe impl Sync for DevExtInner {}
unsafe impl Send for ChildExt {}
unsafe impl Sync for ChildExt {}

impl DevExt {
    pub fn inner(&self) -> Option<&Arc<DevExtInner>> {
        self.inner.get()
    }

    pub fn initialize(&self, inner: DevExtInner) {
        self.inner.call_once(|| Arc::new(inner));
    }

    pub fn new() -> Self {
        Self {
            inner: Once::new(),
        }
    }
}
