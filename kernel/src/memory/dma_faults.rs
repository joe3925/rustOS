use kernel_types::device::StackRole;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use core::task::Poll;
use kernel_executor::runtime::{current_task_token, spawn_detached, wake_task};
use kernel_sync::completion::TaskToken;
use kernel_sync::queues::MpmcQueue;
use kernel_types::pnp::{DeviceErrorHandling, DeviceErrorSource, DeviceFaultClass, IommuFault, IommuFaultRecord};
use spin::Once;
use crate::drivers::pnp::manager::PNP_MANAGER;
use crate::error::error_with_message;
use crate::scheduling::runtime::KernelExecutorPlatform;
use super::{DriverErrorKind, RegisteredDmaDevice, manager};

struct Owner {
    epoch: AtomicU64,
    key: AtomicUsize,
    unit: AtomicU32,
    first: AtomicU32,
    count: AtomicU32,
}

#[derive(Clone, Copy)]
struct FaultRecord {
    unit: u32,
    requester: Option<u32>,
    class: DeviceFaultClass,
    record: IommuFaultRecord,
    key: usize,
    epoch: u64,
}

struct FaultQueue {
    records: MpmcQueue<FaultRecord>,
    owners: [Owner; 512],
    overflow: AtomicBool,
    notified: AtomicBool,
    worker: Once<TaskToken>,
}

static QUEUE: Once<FaultQueue> = Once::new();
static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);
static TICKS: AtomicUsize = AtomicUsize::new(0);
static STARTED: AtomicBool = AtomicBool::new(false);
static QUARANTINED_UNITS: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static QUARANTINED_ALL: AtomicBool = AtomicBool::new(false);

pub(super) fn unit_available(unit: u32) -> bool {
    !QUARANTINED_ALL.load(Ordering::Acquire) && QUARANTINED_UNITS.get(unit as usize / 64)
        .is_some_and(|word| word.load(Ordering::Acquire) & (1 << (unit % 64)) == 0)
}


pub(super) fn init() {
    QUEUE.call_once(|| FaultQueue {
        records: MpmcQueue::new(256),
        owners: core::array::from_fn(|_| Owner {
            epoch: AtomicU64::new(0), key: AtomicUsize::new(0), unit: AtomicU32::new(0),
            first: AtomicU32::new(0), count: AtomicU32::new(0),
        }),
        overflow: AtomicBool::new(false), notified: AtomicBool::new(true), worker: Once::new(),
    });
}

pub(super) fn next_epoch() -> u64 { NEXT_EPOCH.fetch_add(1, Ordering::AcqRel) }

pub(super) fn publish_owner(entry: &RegisteredDmaDevice, unit: u32, first: u32, count: u32) -> Result<(), DriverErrorKind> {
    let queue = QUEUE.get().ok_or(DriverErrorKind::DeviceNotReady)?;
    let key = Arc::as_ptr(&entry.pdo) as usize;
    for owner in &queue.owners {
        let epoch = owner.epoch.load(Ordering::Acquire);
        if epoch == entry.fault_epoch && owner.key.load(Ordering::Relaxed) == key { return Ok(()); }
        if epoch == 0 && owner.epoch.compare_exchange(0, u64::MAX, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            owner.key.store(key, Ordering::Relaxed);
            owner.unit.store(unit, Ordering::Relaxed);
            owner.first.store(first, Ordering::Relaxed);
            owner.count.store(count, Ordering::Relaxed);
            owner.epoch.store(entry.fault_epoch, Ordering::Release);
            return Ok(());
        }
    }
    QUARANTINED_ALL.store(true, Ordering::Release);
    queue.overflow.store(true, Ordering::Release);
    wake();
    Err(DriverErrorKind::InsufficientResources)
}

pub(crate) fn report(unit: u32, requester: Option<u32>, class: DeviceFaultClass, record: IommuFaultRecord) {
    let Some(queue) = QUEUE.get() else { return; };
    let mut record = FaultRecord { unit, requester, class, record, key: 0, epoch: 0 };
    if let Some(requester) = requester {
        for owner in &queue.owners {
            let epoch = owner.epoch.load(Ordering::Acquire);
            if epoch == 0 || epoch == u64::MAX || epoch <= record.epoch { continue; }
            let first = owner.first.load(Ordering::Relaxed);
            let count = owner.count.load(Ordering::Relaxed);
            if owner.unit.load(Ordering::Relaxed) == unit && requester >= first && requester - first < count {
                record.key = owner.key.load(Ordering::Relaxed);
                record.epoch = epoch;
            }
        }
    }
    if record.epoch == 0 {
        if let Some(word) = QUARANTINED_UNITS.get(unit as usize / 64) {
            word.fetch_or(1 << (unit % 64), Ordering::AcqRel);
        } else { QUARANTINED_ALL.store(true, Ordering::Release); }
    }
    if queue.records.try_push_wait_free(record).is_err() {
        QUARANTINED_ALL.store(true, Ordering::Release);
        queue.overflow.store(true, Ordering::Release);
    }
    wake();
}

pub(crate) fn wake() {
    if let Some(queue) = QUEUE.get()
        && !queue.notified.swap(true, Ordering::AcqRel)
        && let Some(&token) = queue.worker.get()
    {
        wake_task::<KernelExecutorPlatform>(token);
    }
}

pub(crate) fn tick() {
    if TICKS.fetch_add(1, Ordering::Relaxed) & 15 == 0 { wake(); }
}

pub(crate) fn start_worker() {
    if STARTED.swap(true, Ordering::AcqRel) { return; }
    spawn_detached::<KernelExecutorPlatform, _>(async {
        let queue = QUEUE.get().expect("DMA fault queue was not initialized");
        queue.worker.call_once(|| {
            current_task_token::<KernelExecutorPlatform>().expect("DMA fault worker has no task token")
        });
        loop {
            poll_fn(|_| {
                if queue.notified.swap(false, Ordering::AcqRel) { Poll::Ready(()) } else { Poll::Pending }
            }).await;
            manager().device_mmu.service_faults();
            loop {
                let record = if queue.overflow.swap(false, Ordering::AcqRel) {
                    Some(FaultRecord { unit: u32::MAX, requester: None, class: DeviceFaultClass::QueueOverflow, record: IommuFaultRecord::QueueOverflow { register: 0, producer: 0, consumer: 0 }, key: 0, epoch: 0 })
                } else { queue.records.try_pop() };
                let Some(record) = record else { break; };
                let targets: Vec<_> = {
                    let state = manager().state.lock();
                    if record.epoch != 0 {
                        state.devices.get(&record.key).filter(|entry| entry.fault_epoch == record.epoch)
                            .map(|entry| vec![entry.pdo.clone()]).unwrap_or_default()
                    } else {
                        state.devices.values().filter(|entry| {
                            record.unit == u32::MAX || entry.runtime.lock().activation.domain()
                                .is_none_or(|domain| domain.translation_unit_index() == record.unit)
                        }).map(|entry| entry.pdo.clone()).collect()
                    }
                };
                for device in targets {
                    let target = device.devnode().and_then(|node| {
                        node.stack.read().as_ref().and_then(|stack| stack.snapshot().iter()
                            .find(|layer| layer.role == StackRole::Function).map(|layer| layer.device.clone()))
                    }).unwrap_or(device);
                    let error = error_with_message(DriverErrorKind::DeviceError,
                        format_args!("IOMMU fault {:?}, unit {}, requester {:?}", record.class, record.unit, record.requester));
                    let _ = PNP_MANAGER.submit_device_error(&target, error,
                        DeviceErrorSource::Iommu(IommuFault { class: record.class, unit: record.unit, requester: record.requester, record: record.record }),
                        DeviceErrorHandling::Remove);
                }
            }
        }
    });
}
