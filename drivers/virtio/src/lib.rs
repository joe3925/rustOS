#![no_std]
#![no_main]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]
#![feature(likely_unlikely)]
use kernel_api::lifecycle_handler;
use kernel_api::pnp::{DeviceError, DeviceErrorOutcome, DeviceErrorSource, FaultRequirement, RemovalCause, RemovalError};
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::Poll;
use alloc::{format, vec};
use alloc::sync::Arc;
use alloc::vec::Vec;
use blk::{
    BlkIoSlots, VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK, VIRTIO_BLK_S_UNSUPP, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FAILED, VIRTIO_STATUS_DEVICE_NEEDS_RESET, init_device, reset_device, set_driver_ok,
};
use completion::{CompletionError, CompletionTable, CompletionToken};
use core::hint::{cold_path, likely, spin_loop, unlikely};
use core::panic::PanicInfo;
use core::ptr::read_volatile;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering, fence};
use core::time::Duration;
use dev_ext::{ChildExt, DevExt, DevExtInner, QueueState};
use io::VirtioPdoIo;
use kernel_api::{println, request_handler};
use kernel_api::device::{
    DeviceInit, DeviceObject, DriverObject, open_protocol_to_next_lower, publish_stack_protocol,
    register_protocol,
};
use kernel_api::dma::{map_buffer, map_persistent_contiguous_backing};
use kernel_api::error::{
    DriverErrorKind, KernelError, ResultErrorContext, error, error_with_message,
};
use kernel_api::irq::{
    HardwareInterruptId, IrqAction, IrqHandleRef, IrqHandle,
    IrqHandleExt, IrqHandler, MsiRequest, bind_wired_interrupt, irq_wait_closed, platform_cpu_ids,
};
use kernel_api::kernel_types::dma::{DmaMappingStrategy, IoBuffer, IoBufferAccess, ToDevice};
use kernel_api::kernel_types::io::{
    DeviceControlOp, DeviceFlushOp, DeviceReadOp, DeviceWriteOp, DiskInfo, ReadSlot,
};
use kernel_api::kernel_types::irq::{
    IRQ_WAIT_FAILED, IrqFrame, IrqMeta, MsiBindingRequest, MsiTarget,
};
use kernel_api::kernel_types::pci::BarKind;
use kernel_api::kernel_types::mmio::MmioRegion;
use kernel_api::kernel_types::pnp::DeviceIds;
use kernel_api::kernel_types::protocol::disk::{DiskInfoProtocol, DiskInfoProtocolVTable};
use kernel_api::kernel_types::protocol::pci::PciProtocol;
use kernel_api::memory::{PhysAddr, VirtAddr, map_mmio_region};
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, InitComplete, PnpOp, PnpOps, QueryDeviceRelations, QueryId,
    QueryResources, RegisterDmaBacking, RemoveDevice, StartDevice,
    create_child_with_init,
};
use kernel_api::request::DeviceControl;
use kernel_api::runtime::{KernelStopwatch, cycle_counter, spawn_owned, yield_once};
use kernel_api::util::panic_common;
use outstanding::{PendingOpPool, SubmittedCompletionPool};
use pci::{
    COMMON_DEVICE_STATUS, COMMON_MSIX_CONFIG, COMMON_QUEUE_MSIX_VECTOR, COMMON_QUEUE_SELECT,
    common_read_u16, common_read_u8, common_write_u16, parse_virtio_caps,
};
use spin::{Mutex, Once, RwLock};
use virtqueue::Virtqueue;

extern crate alloc;

mod blk;
mod completion;
mod dev_ext;
mod dma_region;
mod io;
mod outstanding;
mod pci;
mod virtqueue;
static MOD_NAME: &str = option_env!("CARGO_PKG_NAME").unwrap_or(module_path!());

const COMPLETION_POLL_MIN_NS: u64 = 500_000;
const COMPLETION_POLL_MAX_NS: u64 = 2_000_000;
const COMPLETION_FIT_MIN_SAMPLES: u64 = 32;
const COMPLETION_FIT_FALLBACK_BASE_NS: u64 = 5_000;
const COMPLETION_FIT_FALLBACK_NS_PER_KIB: u64 = 1_250;
const COMPLETION_FIT_MAX_SAMPLE_NS: u64 = 2_000_000;
const COMPLETION_FIT_MAX_X_KIB: u64 = 1024 * 1024;
const COMPLETION_FIT_MAX_SAMPLES: u64 = 1 << 20;

const _: () = {
    let count = COMPLETION_FIT_MAX_SAMPLES as u128;
    let x = COMPLETION_FIT_MAX_X_KIB as u128;
    let y = COMPLETION_FIT_MAX_SAMPLE_NS as u128;
    assert!(count * x * x <= u64::MAX as u128);
    assert!(count * x * y <= u64::MAX as u128);
    assert!(4 * count.pow(3) * x.pow(2) * y <= i128::MAX as u128);
};

fn cleanup_failed_queue_init(
    queue_states: &[QueueState],
    current: &mut Virtqueue,
    remaining: &mut impl Iterator<Item = Virtqueue>,
    msix_allocations: &mut [Option<(IrqHandle, u16)>],
    line_irq_handle: &mut Option<IrqHandle>,
    common_cfg: VirtAddr,
) {
    unsafe { reset_device(common_cfg); }
    while unsafe { common_read_u8(common_cfg, COMMON_DEVICE_STATUS) } != 0 {
        spin_loop();
    }
    for state in queue_states {
        if let Some(handle) = state.irq_handle.get() {
            handle.unregister();
        }
        state
            .queue
            .try_write()
            .expect("queue not locked during cleanup")
            .destroy();
    }
    for allocation in msix_allocations {
        if let Some((handle, _)) = allocation.take() {
            handle.unregister();
        }
    }
    if let Some(handle) = line_irq_handle.take() {
        handle.unregister();
    }
    current.destroy();
    for mut queue in remaining {
        queue.destroy();
    }
}

#[derive(Clone, Copy, Default)]
struct CompletionFit {
    count: u64,
    sum_x: u64,
    sum_y: u64,
    sum_xy: u64,
    sum_x2: u64,
}

#[derive(Default)]
pub(crate) struct CompletionPollPolicy {
    fit: Mutex<CompletionFit>,
}

#[inline]
fn completion_fit_x(byte_len: usize) -> u64 {
    if byte_len == 0 {
        return 0;
    }

    let kib = ((byte_len as u64).saturating_add(1023)) >> 10;
    kib.max(1).min(COMPLETION_FIT_MAX_X_KIB)
}

#[inline]
fn completion_fallback_poll_ns(byte_len: usize) -> Option<usize> {
    let x = completion_fit_x(byte_len);

    if x == 0 {
        return None;
    }

    let ns = COMPLETION_FIT_FALLBACK_BASE_NS
        .saturating_add(x.saturating_mul(COMPLETION_FIT_FALLBACK_NS_PER_KIB));

    if ns > COMPLETION_POLL_MAX_NS {
        None
    } else {
        Some(ns.max(COMPLETION_POLL_MIN_NS) as usize)
    }
}

#[inline]
fn record_completion_fit_sample(policy: &CompletionPollPolicy, byte_len: usize, elapsed_ns: u64) {
    let x = completion_fit_x(byte_len);

    if x == 0 {
        return;
    }

    let y = elapsed_ns.min(COMPLETION_FIT_MAX_SAMPLE_NS);
    let xy = x.saturating_mul(y);
    let x2 = x.saturating_mul(x);

    let Some(mut fit) = policy.fit.try_lock() else { return; };
    if fit.count >= COMPLETION_FIT_MAX_SAMPLES {
        *fit = CompletionFit::default();
    }
    fit.sum_x += x;
    fit.sum_y += y;
    fit.sum_xy += xy;
    fit.sum_x2 += x2;
    fit.count += 1;
}

#[inline]
fn virtio_completion_should_poll(policy: &CompletionPollPolicy, byte_len: usize) -> Option<usize> {
    let x = completion_fit_x(byte_len);

    if x == 0 {
        return None;
    }

    let fit = {
        let Some(fit) = policy.fit.try_lock() else {
            return completion_fallback_poll_ns(byte_len);
        };
        *fit
    };
    let n = fit.count;

    if n < COMPLETION_FIT_MIN_SAMPLES {
        return completion_fallback_poll_ns(byte_len);
    }

    let n = n as i128;
    let x = x as i128;
    let sum_x = fit.sum_x as i128;
    let sum_y = fit.sum_y as i128;
    let sum_xy = fit.sum_xy as i128;
    let sum_x2 = fit.sum_x2 as i128;

    let denom = n * sum_x2 - sum_x * sum_x;

    if denom <= 0 {
        return completion_fallback_poll_ns(byte_len);
    }

    let slope_num = n * sum_xy - sum_x * sum_y;
    let pred_num = sum_y * denom - slope_num * sum_x + slope_num * x * n;
    let pred_den = n * denom;

    if pred_num <= 0 || pred_den <= 0 {
        return completion_fallback_poll_ns(byte_len);
    }
    let ns = ((pred_num + (pred_den / 2)) / pred_den) as u64;

    if ns > COMPLETION_POLL_MAX_NS {
        None
    } else {
        Some(ns.max(COMPLETION_POLL_MIN_NS) as usize)
    }
}
pub(crate) async fn wait_completion_hybrid(
    qs: &QueueState,
    completion: CompletionToken<'_>,
    byte_len: usize,
) -> Result<u8, CompletionError> {
    let profile_timer = KernelStopwatch::start();
    if byte_len >= 4 * 1024 * 1024 && !completion.is_ready() {
        yield_once().await;
    }

    if !completion.is_ready() {
        let poll_ns = virtio_completion_should_poll(&qs.completion_poll, byte_len);
        if poll_ns.is_some() || qs.irq_handle.get().is_none() {
            let poll_timer = KernelStopwatch::start();
            let poll_cycles = poll_ns.map(|ns| {
                (ns as u128 * poll_timer.cycle_counter_frequency_hz() as u128)
                    .div_ceil(1_000_000_000) as u64
            });
            {
                let queue = qs.queue.read();
                if !qs.closed.load(Ordering::Acquire) { queue.set_interrupts(false); }
            }
            loop {
                drain_queue_completions(qs);
                if completion.is_ready() {
                    break;
                }
                if let Some(poll_cycles) = poll_cycles {
                    if cycle_counter().wrapping_sub(poll_timer.start_cycles()) >= poll_cycles
                        && qs.irq_handle.get().is_some()
                    {
                        break;
                    }
                }
                spin_loop();
            }
            {
                let queue = qs.queue.write();
                if !qs.closed.load(Ordering::Acquire) && !qs.polling.load(Ordering::Acquire) {
                    queue.set_interrupts(true);
                }
            }
            drain_queue_completions(qs);
        }
    }

    let result = completion.await;
    let elapsed_ns = profile_timer.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    record_completion_fit_sample(&qs.completion_poll, byte_len, elapsed_ns);
    result
}
#[inline(always)]


pub(crate) fn check_blk_status(operation: &str, status: u8) -> Result<(), KernelError> {
    match status {
        VIRTIO_BLK_S_OK => Ok(()),
        VIRTIO_BLK_S_IOERR => Err(error_with_message(
            DriverErrorKind::DeviceError,
            format_args!("virtio-blk {operation}: I/O error"),
        )),
        VIRTIO_BLK_S_UNSUPP => Err(error_with_message(
            DriverErrorKind::DeviceError,
            format_args!("virtio-blk {operation}: unsupported operation"),
        )),
        other => Err(error_with_message(
            DriverErrorKind::DeviceError,
            format_args!("virtio-blk {operation}: unknown status {other}"),
        )),
    }
}
pub(crate) fn map_request_buffer<'buffer, D>(
    device: &Arc<DeviceObject>,
    buffer: IoBuffer<'buffer, 'buffer, D>,
) -> Result<IoBuffer<'buffer, 'buffer, D>, DriverErrorKind>
where
    D: IoBufferAccess,
{
    if buffer.is_dma_mapped() {
        return Ok(buffer);
    }

    map_buffer(device, buffer, DmaMappingStrategy::SingleContiguous)
        .map_err(|_| DriverErrorKind::InsufficientResources)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(
    driver: &Arc<DriverObject>,
) -> Result<(), KernelError> {
    driver.set_device_add(virtio_device_add);
    Ok(())
}

pub extern "C" fn virtio_device_add(
    _driver: &Arc<DriverObject>,
    dev_init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    let mut pnp_vt = PnpOps::new();
    pnp_vt.start_device.set(virtio_pnp_start);
    pnp_vt.device_error = Some(virtio_device_error);
    pnp_vt.init_complete.set(virtio_init_complete);
    pnp_vt.remove = Some(virtio_pnp_remove);
    pnp_vt.force_remove = Some(virtio_force_remove);
    pnp_vt.query_device_relations.set(virtio_pnp_query_devrels);

    let init = DeviceInit::with_pnp(Some(pnp_vt));
    *dev_init = init;
    dev_init.set_dev_ext_from(DevExt::new());

    Ok(DriverStep::Complete)
}

#[cfg_attr(irq_check, irq::context)]
extern "C" fn virtio_isr(
    _interrupt_id: u32,
    _cpu: u32,
    _frame: &mut IrqFrame,
    _handle: IrqHandleRef<'_>,
    ctx: usize,
) -> IrqAction {
    let isr_va = ctx as *const u8;
    let isr_status = unsafe { read_volatile(isr_va) };

    if likely(isr_status & 1 != 0) {
        IrqAction::RunSoft
    } else {
        cold_path();
        IrqAction::NotMine
    }
}

#[cfg_attr(irq_check, irq::context)]
extern "C" fn virtio_signal_interrupt(
    _interrupt_id: u32,
    _cpu: u32,
    count: u32,
    handle: IrqHandleRef<'_>,
    _ctx: usize,
) {
    handle.signal_n(IrqMeta::new(), count);
}

fn setup_msix_via_pci(
    dev: &Arc<DeviceObject>,
    request: MsiRequest,
    table_index: u16,
) -> Result<IrqHandle, KernelError> {
    let proto = open_protocol_to_next_lower::<PciProtocol>(dev)
        .map_err(|_| error(DriverErrorKind::NoSuchDevice))?;
    let handle = proto.setup_msix(
        request,
        IrqHandler::Soft(virtio_signal_interrupt),
        0,
    )?;
    if !handle.is_null() {
        Ok(handle)
    } else {
        Err(error(DriverErrorKind::DeviceError))
            .with_context(|| format!("configuring virtio MSI-X table index {table_index}"))
    }
}
#[request_handler]
async fn virtio_pnp_start(
    _dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    Ok(DriverStep::Continue)
}

#[request_handler]
async fn virtio_init_complete(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut InitComplete,
) -> Result<DriverStep, KernelError> {
    let proto = match open_protocol_to_next_lower::<PciProtocol>(dev) {
        Ok(p) => p,
        Err(e) => {
            println!("virtio-blk: no PCI protocol on parent");
            return Err(error(e)).with_context(|| "opening the lower PCI protocol for virtio-blk");
        }
    };

    let msix_cap = proto.get_msix()?;

    let mut mapped_bars = Vec::new();
    for i in 0..6 {
        if let Some(bar) = proto.get_bar(i)? {
            if bar.kind == BarKind::Mem32 || bar.kind == BarKind::Mem64 {
                if bar.size > 0 {
                    if let Ok(va) = map_mmio_region(PhysAddr::new(bar.base), bar.size) {
                        if let Some(region) = MmioRegion::new(va, 0, bar.size) {
                            mapped_bars.push((i as u32, region));
                        }
                    }
                }
            }
        }
    }

    if mapped_bars.is_empty() {
        println!("virtio-blk: no memory BARs found");
        return Err(error_with_message(
            DriverErrorKind::DeviceError,
            format_args!("virtio-blk: no memory BARs found"),
        ));
    }
    let gsi = proto.get_gsi()?;
    let int_line = proto.get_interrupt_line()?;

    let (cfg_phys, cfg_len) = match proto.get_config_space_phys()? {
        Some(v) => v,
        None => {
            println!("virtio-blk: no PCI config space resource");
            return Err(error_with_message(
                DriverErrorKind::DeviceError,
                format_args!("virtio-blk: no PCI config space resource"),
            ));
        }
    };

    let cfg_base = match map_mmio_region(PhysAddr::new(cfg_phys), cfg_len) {
        Ok(va) => va,
        Err(_) => {
            println!("virtio-blk: failed to map PCI config space");
            return Err(error_with_message(
                DriverErrorKind::DeviceError,
                format_args!(
                    "virtio-blk: failed to map PCI config space at {cfg_phys:#x} for {cfg_len} bytes"
                ),
            ));
        }
    };

    let caps = match unsafe { parse_virtio_caps(cfg_base.address(), &mapped_bars) } {
        Some(c) => c,
        None => {
            println!("virtio-blk: failed to parse virtio PCI capabilities");
            return Err(error_with_message(
                DriverErrorKind::DeviceError,
                format_args!("virtio-blk: failed to parse virtio PCI capabilities"),
            ));
        }
    };

    drop(cfg_base);

    let init_result = match unsafe { init_device(caps.common_cfg.address(), caps.device_cfg.address(), caps.device_cfg.len()) } {
        Ok(r) => r,
        Err(message) => {
            println!(
                "virtio-blk: device init / feature negotiation failed: {}",
                message
            );
            return Err(error_with_message(
                DriverErrorKind::DeviceError,
                format_args!("virtio-blk: device init / feature negotiation failed: {message}"),
            ));
        }
    };

    let cpu_ids = platform_cpu_ids();
    let cpu_count = cpu_ids.len().max(1);
    let target_queue_count = (init_result.num_queues as usize).min(cpu_count).max(1);

    let mut virtqueues: Vec<Virtqueue> = Vec::with_capacity(target_queue_count);
    for queue_idx in 0..target_queue_count {
        match unsafe { Virtqueue::new(queue_idx as u16, caps.common_cfg.address(), &caps.notify, caps.notify_off_multiplier, &dev) } {
            Ok(vq) => virtqueues.push(vq),
            Err(e) => {
                println!(
                    "virtio-blk: failed to create queue {} with error {}",
                    queue_idx, e
                );
                break;
            }
        }
    }

    if virtqueues.is_empty() {
        println!("virtio-blk: no queues created");
        unsafe { reset_device(caps.common_cfg.address()) };
        return Err(error_with_message(
            DriverErrorKind::DeviceError,
            format_args!("virtio-blk: no queues created; requested {target_queue_count}"),
        ));
    }

    let actual_queue_count = virtqueues.len();
    let mut msix_allocations: Vec<Option<(IrqHandle, u16)>> = Vec::new();

    if msix_cap.is_some() {
        for queue_idx in 0..actual_queue_count {
            let target_cpu = cpu_ids[queue_idx % cpu_count];
            let table_index = queue_idx as u16;

            let request = MsiRequest::pci_msix(MsiTarget::platform_cpu(target_cpu), table_index);

            match setup_msix_via_pci(&dev, request, table_index) {
                Ok(handle) => {
                    unsafe {
                        common_write_u16(
                            caps.common_cfg.address(),
                            COMMON_QUEUE_SELECT,
                            queue_idx as u16,
                        );

                        common_write_u16(
                            caps.common_cfg.address(),
                            COMMON_QUEUE_MSIX_VECTOR,
                            table_index,
                        );
                    }

                    let readback = unsafe {
                        common_read_u16(caps.common_cfg.address(), COMMON_QUEUE_MSIX_VECTOR)
                    };

                    if readback == 0xFFFF {
                        println!("virtio-blk: device rejected MSI-X for queue {}", queue_idx);

                        handle.unregister();
                        break;
                    }

                    if let Err(error) = handle.set_device(dev) {
                        handle.unregister();
                        println!("virtio-blk: cannot register MSI-X owner: {error:?}");
                        break;
                    }
                    msix_allocations.push(Some((handle, table_index)));
                }

                Err(e) => {
                    println!(
                        "virtio-blk: MSI-X setup failed for queue {}: {}",
                        queue_idx, e,
                    );

                    break;
                }
            }
        }

        if !msix_allocations.is_empty() {
            unsafe {
                common_write_u16(caps.common_cfg.address(), COMMON_MSIX_CONFIG, 0);
            }
        }
    }

    let (final_queue_count, use_msix) =
        if msix_allocations.len() == actual_queue_count && !msix_allocations.is_empty() {
            (actual_queue_count, true)
        } else if msix_allocations.is_empty() {
            (1, false)
        } else {
            for vq in virtqueues.iter_mut().skip(msix_allocations.len()) {
                vq.destroy();
            }
            (msix_allocations.len().max(1), true)
        };

    virtqueues.truncate(final_queue_count);

    let mut line_irq_handle: Option<IrqHandle> = if !use_msix {
        if let Some(g) = gsi {
            let handle = bind_wired_interrupt(
                HardwareInterruptId(g as u32),
                IrqHandler::Split {
                    hard: virtio_isr,
                    soft: virtio_signal_interrupt,
                },
                caps.isr_cfg.address().as_u64() as usize,
            );
            let handle = handle.filter(|handle| {
                if handle.set_device(dev).is_ok() { true } else { handle.unregister(); false }
            });
            if handle.is_none() {
                println!("virtio-blk: failed to bind INTx GSI {g}; using polling");
            }
            handle
        } else {
            println!(
                "virtio-blk: no interrupt route (PCI line {:?}); using polling",
                int_line
            );
            None
        }
    } else {
        None
    };

    let completion_poll = Arc::new(CompletionPollPolicy::default());
    let mut queue_states: Vec<QueueState> = Vec::with_capacity(final_queue_count);
    let mut virtqueue_iter = virtqueues.into_iter();

    for i in 0..final_queue_count {
        let mut vq = virtqueue_iter
            .next()
            .expect("virtio-blk: virtqueue missing during init");

        let arena = match BlkIoSlots::new(vq.size as usize, &dev) {
            Ok(a) => a,
            Err(err) => {
                println!(
                    "virtio-blk: failed to create slots for queue {} with size {}",
                    i, vq.size
                );

                cleanup_failed_queue_init(
                    &queue_states,
                    &mut vq,
                    &mut virtqueue_iter,
                    &mut msix_allocations,
                    &mut line_irq_handle,
                    caps.common_cfg.address(),
                );

                return Err(err).with_context(|| {
                    format!("allocating descriptor storage for virtio queue {i}")
                });
            }
        };
        let vq_capacity = vq.size as usize;

        let completion_slots = match CompletionTable::new(vq_capacity) {
            Some(slots) => slots,
            None => {
                println!(
                    "virtio-blk: failed to create completion slots for queue {} with size {}",
                    i, vq.size
                );

                cleanup_failed_queue_init(
                    &queue_states,
                    &mut vq,
                    &mut virtqueue_iter,
                    &mut msix_allocations,
                    &mut line_irq_handle,
                    caps.common_cfg.address(),
                );
                return Err(error_with_message(
                    DriverErrorKind::DeviceError,
                    format_args!(
                        "virtio-blk: failed to create {vq_capacity} completion slots for queue {i}"
                    ),
                ));
            }
        };

        let read_ops = match PendingOpPool::new(vq_capacity) {
            Some(pool) => pool,
            None => {
                println!(
                    "virtio-blk: failed to create read outstanding pool for queue {} with size {}",
                    i, vq.size
                );

                cleanup_failed_queue_init(
                    &queue_states,
                    &mut vq,
                    &mut virtqueue_iter,
                    &mut msix_allocations,
                    &mut line_irq_handle,
                    caps.common_cfg.address(),
                );
                return Err(error(DriverErrorKind::InsufficientResources)).with_context(|| {
                    format!(
                        "allocating {vq_capacity} outstanding read slots for virtio queue {i}"
                    )
                });
            }
        };

        let write_ops = match PendingOpPool::new(vq_capacity) {
            Some(pool) => pool,
            None => {
                println!(
                    "virtio-blk: failed to create write outstanding pool for queue {} with size {}",
                    i, vq.size
                );

                cleanup_failed_queue_init(
                    &queue_states,
                    &mut vq,
                    &mut virtqueue_iter,
                    &mut msix_allocations,
                    &mut line_irq_handle,
                    caps.common_cfg.address(),
                );
                return Err(error(DriverErrorKind::InsufficientResources)).with_context(|| {
                    format!(
                        "allocating {vq_capacity} outstanding write slots for virtio queue {i}"
                    )
                });
            }
        };

        let submitted_completions = match SubmittedCompletionPool::new(vq_capacity) {
            Some(pool) => pool,
            None => {
                println!(
                    "virtio-blk: failed to create submitted completion pool for queue {} with size {}",
                    i, vq.size
                );

                cleanup_failed_queue_init(
                    &queue_states,
                    &mut vq,
                    &mut virtqueue_iter,
                    &mut msix_allocations,
                    &mut line_irq_handle,
                    caps.common_cfg.address(),
                );
                return Err(error(DriverErrorKind::InsufficientResources)).with_context(|| {
                    format!(
                        "allocating {vq_capacity} submitted-completion slots for virtio queue {i}"
                    )
                });
            }
        };

        let used_idx = vq.used_idx_ptr();

        let irq_handle = if use_msix && i < msix_allocations.len() {
            msix_allocations[i].take().map(|(handle, _)| handle)
        } else if i == 0 && !use_msix {
            line_irq_handle.take()
        } else {
            None
        };
        let irq_handle_once = Once::new();
        if let Some(handle) = irq_handle {
            irq_handle_once.call_once(|| handle);
        }

        queue_states.push(QueueState {
            closed: AtomicBool::new(false),
            polling: AtomicBool::new(false),
            drain_waker: Mutex::new(None),
            queue: RwLock::new(vq),
            arena,
            irq_handle: irq_handle_once,
            completion_slots,
            completion_poll: completion_poll.clone(),
            read_ops,
            write_ops,
            submitted_completions,
            used_idx,
            last_drained_used_idx: AtomicU16::new(0),
        });
    }

    for (idx, qs) in queue_states.iter().enumerate() {
        unsafe {
            common_write_u16(caps.common_cfg.address(), COMMON_QUEUE_SELECT, idx as u16);
        }
        let vq = qs.queue.try_write().expect("queue not locked during init");
        unsafe { vq.enable(caps.common_cfg.address()) };
    }

    unsafe { set_driver_ok(caps.common_cfg.address()) };

    let status = unsafe { common_read_u8(caps.common_cfg.address(), COMMON_DEVICE_STATUS) };
    if status & VIRTIO_STATUS_FAILED != 0 || status & VIRTIO_STATUS_DRIVER_OK == 0 {
        println!(
            "virtio-blk: device status bad after DRIVER_OK: status={:#x}",
            status
        );
        unsafe { reset_device(caps.common_cfg.address()) };
        while unsafe { common_read_u8(caps.common_cfg.address(), COMMON_DEVICE_STATUS) } != 0 {
            yield_once().await;
        }
        for qs in queue_states.iter() {
            if let Some(h) = qs.irq_handle.get() {
                h.unregister();
            }
            qs.queue
                .try_write()
                .expect("queue not locked during cleanup")
                .destroy();
        }
        return Err(error_with_message(
            DriverErrorKind::DeviceError,
            format_args!("virtio-blk: device status bad after DRIVER_OK: status={status:#x}"),
        ));
    }

    let dx = dev.try_devext::<DevExt>().expect("virtio: DevExt missing");
    dx.initialize(DevExtInner {
        caps,
        queues: queue_states,
        rr_counter: AtomicUsize::new(0),
        capacity: init_result.capacity,
        flush_supported: init_result.flush_supported,
    });
    if let Some(inner) = dx.inner() {
        for queue_idx in 0..inner.queues.len() {
            if let Some(handle) = inner.queues[queue_idx].irq_handle.get().copied() {
                spawn_owned(dev, move |context| async move {
                    if let Ok(state) = context.try_devext::<DevExt>() {
                        if let Some(inner) = state.inner() {
                            queue_drain_loop(inner, queue_idx, handle).await;
                        }
                    }
                }).map_err(error)?;
            }
        }
    }

    Ok(DriverStep::Complete)
}

#[lifecycle_handler]
async fn virtio_device_error(
    dev: &Arc<DeviceObject>,
    fault: &DeviceError,
) -> Result<DeviceErrorOutcome, KernelError> {
    println!("virtio-blk: device error incident={} generation={} requirement={:?} source={:?} dropped={}: {}",
        fault.incident, fault.generation, fault.requirement, fault.source, fault.dropped_records, fault.error);
    if fault.requirement != FaultRequirement::RecoveryAllowed {
        return Ok(DeviceErrorOutcome::Remove);
    }
    let DeviceErrorSource::Interrupt(interrupt) = fault.source else {
        return Ok(DeviceErrorOutcome::Remove);
    };
    let dx = dev.try_devext::<DevExt>().map_err(|_| error(DriverErrorKind::DeviceNotReady))?;
    let inner = dx.inner().ok_or_else(|| error(DriverErrorKind::DeviceNotReady))?;
    let Some((index, queue)) = inner.queues.iter().enumerate()
        .find(|(_, queue)| queue.irq_handle.get() == Some(&interrupt.handle)) else {
        println!("virtio-blk: interrupt error does not match a queue; removing device");
        return Ok(DeviceErrorOutcome::Remove);
    };
    let status = unsafe { common_read_u8(inner.caps.common_cfg.address(), COMMON_DEVICE_STATUS) };
    if status & VIRTIO_STATUS_DRIVER_OK == 0
        || status & (VIRTIO_STATUS_FAILED | VIRTIO_STATUS_DEVICE_NEEDS_RESET) != 0 {
        println!("virtio-blk: cannot recover interrupt delivery with device status {status:#x}");
        return Ok(DeviceErrorOutcome::Remove);
    }
    {
        let vq = queue.queue.write();
        if queue.closed.load(Ordering::Acquire) { return Ok(DeviceErrorOutcome::Remove); }
        queue.polling.store(true, Ordering::Release);
        vq.set_interrupts(false);
    }
    queue.wake_drain();
    drain_queue_completions(queue);
    println!("virtio-blk: recovered queue {index} interrupt failure {:?}; using completion polling", interrupt.reason);
    Ok(DeviceErrorOutcome::Recovered)
}

#[lifecycle_handler]
async fn virtio_pnp_remove(dev: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    if let Ok(dx) = dev.try_devext::<DevExt>() {
        if let Some(inner) = dx.inner() {
            unsafe { reset_device(inner.caps.common_cfg.address()) };
            while unsafe { common_read_u8(inner.caps.common_cfg.address(), COMMON_DEVICE_STATUS) } != 0 {
                yield_once().await;
            }
            for queue in &inner.queues {
                let _queue = queue.queue.write();
                queue.closed.store(true, Ordering::Release);
                queue.wake_drain();
                if let Some(handle) = queue.irq_handle.get() { handle.unregister(); }
            }
            dev.join_tasks().await;
            for queue in &inner.queues {
                queue.queue.write().destroy();
                queue.completion_slots.cancel_all();
            }
        }
    }

    Ok(())
}

#[lifecycle_handler]
async fn virtio_force_remove(dev: &Arc<DeviceObject>, _cause: &RemovalCause) -> Result<(), KernelError> {
    let controller = match dev.try_devext::<ChildExt>() {
        Ok(child) => child.parent_device.upgrade().ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?,
        Err(_) => dev.clone(),
    };
    let dx = controller.try_devext::<DevExt>().map_err(|_| error(DriverErrorKind::NoSuchDevice))?;
    let Some(inner) = dx.inner() else { return Ok(()); };
    if !kernel_api::dma::query_device_state(&controller).is_some_and(|state| state.quiesced != 0) {
        return Err(error(DriverErrorKind::DeviceNotReady));
    }
    for queue in &inner.queues {
        let _queue = queue.queue.write();
        queue.closed.store(true, Ordering::Release);
        queue.wake_drain();
        queue.completion_slots.cancel_all();
    }
    if Arc::ptr_eq(dev, &controller) {
        for queue in &inner.queues {
            if let Some(handle) = queue.irq_handle.get() { handle.unregister(); }
        }
        dev.join_tasks().await;
        for queue in &inner.queues { queue.queue.write().destroy(); }
    }
    Ok(())
}

#[request_handler]
async fn virtio_pnp_query_devrels(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    let relation = req.relation;
    if relation == DeviceRelationType::BusRelations {
        create_child_pdo(dev)?;
        return Ok(DriverStep::Complete);
    }
    Ok(DriverStep::Continue)
}

fn create_child_pdo(parent: &Arc<DeviceObject>) -> Result<(), KernelError> {
    let dx = match parent.try_devext::<DevExt>() {
        Ok(x) => x,
        Err(_) => return Err(error(DriverErrorKind::DeviceNotReady)),
    };

    let Some(inner) = dx.inner() else { return Err(error(DriverErrorKind::DeviceNotReady)); };
    let capacity = inner.capacity;
    let Some(total_bytes) = capacity.checked_mul(512) else { return Err(error(DriverErrorKind::DeviceNotReady)); };

    let ids = DeviceIds {
        hardware: vec!["VirtIO\\Disk".into(), "GenDisk".into()],
        compatible: vec!["VirtIO\\Disk".into(), "GenDisk".into()],
    };

    let mut pnp_vt = PnpOps::new();
    pnp_vt.query_id.set(virtio_pdo_query_id);
    pnp_vt.remove = Some(virtio_pnp_remove);
    pnp_vt.force_remove = Some(virtio_force_remove);

    pnp_vt.start_device.set(virtio_pdo_start);
    pnp_vt
        .register_dma_backing
        .set(virtio_pdo_register_dma_backing);

    let disk_info = DiskInfo {
        logical_block_size: 512,
        physical_block_size: 512,
        total_logical_blocks: capacity,
        total_bytes_low: total_bytes,
        total_bytes_high: 0,
    };

    let mut child_init = DeviceInit::with_pnp(Some(pnp_vt));
    child_init.ops.register::<DeviceReadOp, VirtioPdoIo>();
    child_init.ops.register::<DeviceWriteOp, VirtioPdoIo>();
    child_init.ops.register::<DeviceControlOp, VirtioPdoIo>();
    child_init.ops.register::<DeviceFlushOp, VirtioPdoIo>();
    child_init.set_dev_ext_from(ChildExt {
        parent_device: Arc::downgrade(parent),
        disk_info,
    });

    let parent_dn = parent.devnode().unwrap();
    let (devnode, pdo) = create_child_with_init(
        parent,
        "VirtIO_Disk_0".into(),
        format!("{}\\VirtIO\\Disk_0", parent_dn.instance_path),
        ids,
        Some("disk".into()),
        child_init,
    )?;
    Ok(())
}

/// Tracks concurrent submitters on a queue so only the last one kicks.
/// Notify happens automatically in Drop — no manual finish call required.
pub(crate) fn drain_queue_completions(qs: &QueueState) -> usize {
    if likely(!qs.has_pending_used()) {
        return 0;
    }

    let mut drained = 0usize;
    let mut vq = qs.queue.write();
    if qs.closed.load(Ordering::Acquire) { return 0; }
    while let Some((head, _len)) = vq.pop_used() {
        if unlikely(head as usize >= qs.completion_slots.len()) {
            cold_path();
            panic!(
                "virtio: device returned out-of-bounds descriptor index {}",
                head
            );
        }
        fence(Ordering::Acquire);
        let status = qs.arena.get_status(head);
        vq.free_chain(head);
        if unlikely(!qs.completion_slots.complete_head(head, status)) {
            cold_path();
            panic!("virtio: completed descriptor had no waiter");
        }
        drained += 1;
    }
    qs.last_drained_used_idx
        .store(vq.last_used_idx(), Ordering::Release);
    drained
}

/// Drain loop run as one background task per queue.
/// Waits for an IRQ, drains the entire used ring under the write lock,
/// frees descriptor chains, and delivers completion results via the per-head
/// completion slots. Exits when the IRQ handle is closed (device removal).
async fn queue_drain_loop(inner: &DevExtInner, queue_idx: usize, irq_handle: IrqHandle) {
    let meta = IrqMeta {
        tag: 0,
        data: [0; 3],
    };
    let qs = &inner.queues[queue_idx];

    loop {
        if qs.closed.load(Ordering::Acquire) { break; }
        if qs.polling.load(Ordering::Acquire) {
            poll_fn(|cx| {
                let queue = qs.queue.read();
                let mut wake = qs.drain_waker.lock();
                if qs.closed.load(Ordering::Acquire) || queue.num_free != queue.size {
                    *wake = None;
                    return Poll::Ready(());
                }
                if wake.as_ref().is_none_or(|waker| !waker.will_wake(cx.waker())) {
                    *wake = Some(cx.waker().clone());
                }
                Poll::Pending
            }).await;
            if qs.closed.load(Ordering::Acquire) { break; }
            drain_queue_completions(qs);
            yield_once().await;
            continue;
        }
        let mut wait = pin!(irq_handle.wait(meta));
        let mut failed = false;
        let result = poll_fn(|cx| {
            let mut wake = qs.drain_waker.lock();
            if qs.closed.load(Ordering::Acquire) || qs.polling.load(Ordering::Acquire) {
                *wake = None;
                return Poll::Ready(None);
            }
            if wake.as_ref().is_none_or(|waker| !waker.will_wake(cx.waker())) {
                *wake = Some(cx.waker().clone());
            }
            if failed { return Poll::Pending; }
            match wait.as_mut().poll(cx) {
                Poll::Ready(result) if result.code == IRQ_WAIT_FAILED || irq_wait_closed(result) => {
                    failed = true;
                    Poll::Pending
                }
                Poll::Ready(result) => { *wake = None; Poll::Ready(Some(result)) }
                Poll::Pending => Poll::Pending,
            }
        }).await;
        if result.is_some() { drain_queue_completions(qs); }
    }
    qs.drain_waker.lock().take();
}

#[request_handler]
pub async fn virtio_pdo_start(
    _dev: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    if let Some(dn) = _dev.devnode() {
            register_protocol::<DiskInfoProtocol>(_dev, &VIRTIO_DISK_INFO_VTABLE)
                .map_err(error)
                .with_context(|| "registering the virtio disk-info protocol")?;
            publish_stack_protocol::<DiskInfoProtocol>(&dn)
                .map_err(error)
                .with_context(|| "publishing the virtio disk-info protocol")?;
    }
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn virtio_pdo_query_id(
    pdo: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut QueryId,
) -> Result<DriverStep, KernelError> {
    kernel_api::pnp::query_stored_device_id(pdo, req)
}

#[request_handler]
pub async fn virtio_pdo_register_dma_backing<'data>(
    pdo: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut RegisterDmaBacking<'data>,
) -> Result<DriverStep, KernelError> {
    let child = pdo.try_devext::<ChildExt>().map_err(|_| error(DriverErrorKind::NoSuchDevice))?;
    let parent = child.parent_device.upgrade().ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;

    let backing = req.backing;

    map_persistent_contiguous_backing(&parent, backing)
        .map_err(|_| error(DriverErrorKind::InsufficientResources))
        .with_context(|| "mapping persistent contiguous DMA backing for virtio-blk")?;
    Ok(DriverStep::Complete)
}

extern "C" fn virtio_disk_info(device: &Arc<DeviceObject>) -> Result<DiskInfo, KernelError> {
    let ext = device
        .try_devext::<ChildExt>()
        .map_err(|_| error(DriverErrorKind::NoSuchDevice))
        .with_context(|| "querying disk geometry from a virtio PDO without child state")?;
    Ok(ext.disk_info)
}
const VIRTIO_DISK_INFO_VTABLE: DiskInfoProtocolVTable = DiskInfoProtocolVTable::new(virtio_disk_info);
