#![cfg(target_arch = "x86_64")]
#![no_std]
#![no_main]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]

use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use alloc::{format, vec};
use core::cmp::min;
use core::marker::PhantomData;
use core::panic::PanicInfo;
use core::ptr;
use core::str::from_utf8;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use core::time::Duration;
use dev_ext::{ControllerState, DevExt, Ports};
use kernel_api::device::{DeviceInit, DeviceObject, DriverObject, Protocol, publish_stack_protocol};
use kernel_api::error::{DriverErrorKind, ErrorKind, KernelError, ResultErrorContext, error};
use kernel_api::irq::{
    HardwareInterruptId, InterruptTrigger, IrqAction, IrqHandle, IrqHandleExt, IrqHandleRef, IrqHandler,
    bind_wired_interrupt, irq_wait_ok,
};
use kernel_api::kernel_types::dma::{FromDevice, IoBuffer, IoBufferAccess, ToDevice};
use kernel_api::kernel_types::io::{
    DeviceFlush, DeviceFlushOp, DeviceRead, DeviceReadOp, DeviceWrite, DeviceWriteOp, DiskInfo,
};
use kernel_api::kernel_types::irq::{IrqFrame, IrqMeta};
use kernel_api::kernel_types::pci::BarKind;
use kernel_api::kernel_types::pnp::{DeviceIds, RemovalCause, RemovalError};
use kernel_api::lifecycle_handler;
use kernel_api::kernel_types::port::Port;
use kernel_api::protocol::disk::DiskInfoClient;
use kernel_api::protocol::pci::{PciClient, PciProtocol};
use kernel_api::pnp::pnp::send_next_lower;
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, InitComplete, PnpOps, QueryDeviceRelations, QueryId,
    QueryIdType, QueryResources, RegisterDmaBacking, ResourceKind, ResourceSet, StartDevice, create_child_with_init,
};
use kernel_api::request::{Flush, Read, Write};
use kernel_api::request_handler;
use kernel_api::runtime::KernelStopwatch;
#[cfg(not(test))]
use kernel_api::util::panic_common;
use kernel_api::util::wait_duration;

extern crate alloc;

mod dev_ext;

static MOD_NAME: &str = option_env!("CARGO_PKG_NAME").unwrap_or(module_path!());

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}

const ATA_CMD_IDENTIFY: u8 = 0xEC;
const ATA_CMD_READ_SECTORS: u8 = 0x20;
const ATA_CMD_WRITE_SECTORS: u8 = 0x30;
const ATA_CMD_FLUSH_CACHE: u8 = 0xE7;

const ATA_SR_BSY: u8 = 1 << 7;
const ATA_SR_DRDY: u8 = 1 << 6;
const ATA_SR_DRQ: u8 = 1 << 3;
const ATA_SR_ERR: u8 = 1 << 0;

const TIMEOUT_MS: u64 = 10000;

#[derive(Clone, Copy)]
struct PhysRun {
    cpu_addr: usize,
    byte_len: usize,
}

fn visit_phys_runs<Access: IoBufferAccess>(
    buffer: &IoBuffer<'_, '_, Access>,
    len: usize,
    mut visit: impl FnMut(PhysRun) -> bool,
) -> Option<()> {
    if buffer.len() < len {
        return None;
    }
    let mut remaining = len;
    for region in buffer.regions() {
        if remaining == 0 {
            break;
        }
        let mut region_remaining = min(region.len(), remaining);
        let mut frame_offset = region.frame_offset();
        for frame in region.page_frames() {
            if region_remaining == 0 {
                break;
            }
            let frame_len = usize::try_from(frame.len()).ok()?;
            if frame_offset >= frame_len {
                frame_offset -= frame_len;
                continue;
            }
            let cpu_base = frame.cpu_address().as_u64() as usize;
            if cpu_base == 0 {
                return None;
            }
            let take = min(region_remaining, frame_len - frame_offset);
            let cpu_addr = cpu_base.checked_add(frame_offset)?;
            cpu_addr.checked_add(take)?;
            if !visit(PhysRun {
                cpu_addr,
                byte_len: take,
            }) {
                return None;
            }
            region_remaining -= take;
            remaining -= take;
            frame_offset = 0;
        }
        if region_remaining != 0 {
            return None;
        }
    }
    (remaining == 0).then_some(())
}

struct PhysCursor<'a, Access> {
    runs: Vec<PhysRun>,
    run_idx: usize,
    run_offset: usize,
    remaining: usize,
    _buffer: PhantomData<&'a mut Access>,
}

impl<'a, Access: IoBufferAccess> PhysCursor<'a, Access> {
    fn from_buffer(buffer: &'a mut IoBuffer<'_, '_, Access>, len: usize) -> Option<Self> {
        let mut runs = Vec::new();
        visit_phys_runs(buffer, len, |run| {
            if runs.try_reserve(1).is_err() {
                return false;
            }
            runs.push(run);
            true
        })?;
        Some(Self {
            runs,
            run_idx: 0,
            run_offset: 0,
            remaining: len,
            _buffer: PhantomData,
        })
    }

    fn next_byte(&mut self) -> Option<*mut u8> {
        if self.remaining == 0 {
            return None;
        }
        let run = self.runs.get(self.run_idx)?;
        let address = run.cpu_addr.checked_add(self.run_offset)?;
        self.remaining -= 1;
        self.run_offset += 1;
        if self.run_offset == run.byte_len {
            self.run_idx += 1;
            self.run_offset = 0;
        }
        Some(address as *mut u8)
    }
}

impl PhysCursor<'_, ToDevice> {
    fn read_u16_le(&mut self) -> Option<u16> {
        let lo = unsafe { ptr::read(self.next_byte()?) };
        let hi = unsafe { ptr::read(self.next_byte()?) };
        Some(u16::from_le_bytes([lo, hi]))
    }
}

impl PhysCursor<'_, FromDevice> {
    fn write_u16_le(&mut self, value: u16) -> bool {
        let Some(lo) = self.next_byte() else {
            return false;
        };
        let Some(hi) = self.next_byte() else {
            return false;
        };
        let [a, b] = value.to_le_bytes();
        unsafe {
            ptr::write(lo, a);
            ptr::write(hi, b);
        }
        true
    }
}

#[cfg_attr(irq_check, irq::context)]
extern "C" fn ide_isr(
    _interrupt_id: u32,
    _cpu: u32,
    _frame: &mut IrqFrame,
    _handle: IrqHandleRef<'_>,
    ctx: usize,
) -> IrqAction {
    let io_base = ctx as u16;
    let mut status_port: Port<u8> = Port::new(io_base + 7);
    let _status = unsafe { status_port.read() };

    IrqAction::RunSoft
}

#[cfg_attr(irq_check, irq::context)]
extern "C" fn ide_signal_interrupt(
    _interrupt_id: u32,
    _cpu: u32,
    count: u32,
    handle: IrqHandleRef<'_>,
    _ctx: usize,
) {
    handle.signal_n(IrqMeta::new(), count);
}

#[repr(C)]
pub struct ChildExt {
    pub parent_device: Weak<DeviceObject>,
    pub dh: AtomicU8,
    pub present: AtomicBool,
    pub disk_info: DiskInfo,
}

struct IdePdoIo;

#[derive(Clone, Copy)]
struct IdeIoValidationError {
    kind: DriverErrorKind,
    offset: u64,
    len: usize,
    reason: &'static str,
}

impl IdeIoValidationError {
    const fn new(kind: DriverErrorKind, offset: u64, len: usize, reason: &'static str) -> Self {
        Self {
            kind,
            offset,
            len,
            reason,
        }
    }
}

#[inline]
fn ide_lba_sectors(offset: u64, len: usize) -> Result<Option<(u32, u32)>, IdeIoValidationError> {
    if len == 0 {
        return Ok(None);
    }

    if (offset & 0x1ff) != 0 || (len & 0x1ff) != 0 {
        return Err(IdeIoValidationError::new(
            DriverErrorKind::InvalidParameter,
            offset,
            len,
            "offset or length is not 512-byte aligned",
        ));
    }

    let sector_count = len >> 9;
    if sector_count == 0 || sector_count > u32::MAX as usize {
        return Err(IdeIoValidationError::new(
            DriverErrorKind::InvalidParameter,
            offset,
            len,
            "sector count does not fit in u32",
        ));
    }

    let lba = offset >> 9;
    let sectors = sector_count as u32;

    let Some(end_lba) = lba.checked_add(sectors as u64) else {
        return Err(IdeIoValidationError::new(
            DriverErrorKind::InvalidParameter,
            offset,
            len,
            "LBA range overflowed",
        ));
    };

    if end_lba > (1u64 << 28) {
        return Err(IdeIoValidationError::new(
            DriverErrorKind::InvalidParameter,
            offset,
            len,
            "LBA range exceeds IDE LBA28",
        ));
    }

    Ok(Some((lba as u32, sectors)))
}

fn validate_ide_entry<Access: IoBufferAccess>(
    offset: u64,
    len: usize,
    no_buffer: bool,
    buffer: Option<&IoBuffer<'_, '_, Access>>,
) -> Result<bool, IdeIoValidationError> {
    if ide_lba_sectors(offset, len)?.is_none() {
        return Ok(false);
    }
    if no_buffer {
        return Err(IdeIoValidationError::new(
            DriverErrorKind::InvalidParameter,
            offset,
            len,
            "request has no buffer",
        ));
    }
    let buffer = buffer.ok_or_else(|| {
        IdeIoValidationError::new(
            DriverErrorKind::InvalidParameter,
            offset,
            len,
            "request buffer is missing",
        )
    })?;
    if visit_phys_runs(buffer, len, |_| true).is_none() {
        return Err(IdeIoValidationError::new(
            DriverErrorKind::InsufficientResources,
            offset,
            len,
            "buffer cannot be represented as physical runs",
        ));
    }
    Ok(true)
}

impl DeviceRead for IdePdoIo {
    #[request_handler]
    async fn handler<'req, 'data, 'b>(
        pdo: &Arc<DeviceObject>,
        req: &'b mut [Read<'data>],
    ) -> Result<DriverStep, KernelError> {
        let cdx = match pdo.try_devext::<ChildExt>() {
            Ok(x) => x,
            Err(_) => {
                return Err(error(DriverErrorKind::NoSuchDevice))
                    .with_context(|| "reading from an IDE PDO without IDE child state");
            }
        };

        if !cdx.present.load(Ordering::Acquire) {
            return Err(error(DriverErrorKind::NoSuchDevice))
                .with_context(|| "reading from an IDE disk that is no longer present");
        }

        let parent = match cdx.parent_device.upgrade() {
            Some(p) => p,
            None => {
                return Err(error(DriverErrorKind::NoSuchDevice))
                    .with_context(|| "reading from an IDE disk whose controller was removed");
            }
        };

        let dx = match parent.try_devext::<DevExt>() {
            Ok(dx) => dx,
            Err(_) => {
                return Err(error(DriverErrorKind::NoSuchDevice))
                    .with_context(|| "reading from an IDE disk whose controller state is missing");
            }
        };

        let any = {
            let r = &*req;
            match r.iter().try_fold(false, |any, entry| {
                validate_ide_entry(
                    entry.offset,
                    entry.len,
                    entry.no_buffer,
                    entry.buffer.as_ref(),
                )
                .map(|present| present || any)
            }) {
                Ok(any) => any,
                Err(validation) => {
                    return Err(error(validation.kind)).with_context(|| {
                        format!(
                            "validating IDE read at offset {} with length {}: {}",
                            validation.offset, validation.len, validation.reason
                        )
                    });
                }
            }
        };

        if !any {
            return Ok(DriverStep::Complete);
        }

        let dh = cdx.dh.load(Ordering::Acquire);
        let irq = dx.irq();

        let mut ctrl = dx.controller.lock().await;
        for entry in req.iter_mut() {
            let Some((lba, sectors)) = ide_lba_sectors(entry.offset, entry.len)
                .map_err(|validation| error(validation.kind))?
            else {
                continue;
            };
            let buffer = entry
                .buffer
                .as_mut()
                .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
            let cursor = PhysCursor::from_buffer(buffer, entry.len)
                .ok_or_else(|| error(DriverErrorKind::InsufficientResources))?;
            if !ata_pio_read_phys_async(&mut ctrl, irq, dh, lba, sectors, cursor).await {
                return Err(error(DriverErrorKind::DeviceError)).with_context(|| {
                    format!("IDE PIO read failed at LBA {lba} for {sectors} sectors")
                });
            }
        }
        Ok(DriverStep::Complete)
    }
}

impl DeviceWrite for IdePdoIo {
    #[request_handler]
    async fn handler<'req, 'data, 'b>(
        pdo: &Arc<DeviceObject>,
        req: &'b mut [Write<'data>],
    ) -> Result<DriverStep, KernelError> {
        let cdx = match pdo.try_devext::<ChildExt>() {
            Ok(x) => x,
            Err(_) => {
                return Err(error(DriverErrorKind::NoSuchDevice))
                    .with_context(|| "writing to an IDE PDO without IDE child state");
            }
        };

        if !cdx.present.load(Ordering::Acquire) {
            return Err(error(DriverErrorKind::NoSuchDevice))
                .with_context(|| "writing to an IDE disk that is no longer present");
        }

        let parent = match cdx.parent_device.upgrade() {
            Some(p) => p,
            None => {
                return Err(error(DriverErrorKind::NoSuchDevice))
                    .with_context(|| "writing to an IDE disk whose controller was removed");
            }
        };

        let dx = match parent.try_devext::<DevExt>() {
            Ok(dx) => dx,
            Err(_) => {
                return Err(error(DriverErrorKind::NoSuchDevice))
                    .with_context(|| "writing to an IDE disk whose controller state is missing");
            }
        };

        let any = {
            let r = &*req;
            match r.iter().try_fold(false, |any, entry| {
                validate_ide_entry(
                    entry.offset,
                    entry.len,
                    entry.no_buffer,
                    entry.buffer.as_ref(),
                )
                .map(|present| present || any)
            }) {
                Ok(any) => any,
                Err(validation) => {
                    return Err(error(validation.kind)).with_context(|| {
                        format!(
                            "validating IDE write at offset {} with length {}: {}",
                            validation.offset, validation.len, validation.reason
                        )
                    });
                }
            }
        };

        if !any {
            return Ok(DriverStep::Complete);
        }

        let dh = cdx.dh.load(Ordering::Acquire);
        let irq = dx.irq();

        let mut ctrl = dx.controller.lock().await;
        for entry in req.iter_mut() {
            let Some((lba, sectors)) = ide_lba_sectors(entry.offset, entry.len)
                .map_err(|validation| error(validation.kind))?
            else {
                continue;
            };
            let buffer = entry
                .buffer
                .as_mut()
                .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
            let cursor = PhysCursor::from_buffer(buffer, entry.len)
                .ok_or_else(|| error(DriverErrorKind::InsufficientResources))?;
            if !ata_pio_write_phys_async(&mut ctrl, irq, dh, lba, sectors, cursor).await {
                return Err(error(DriverErrorKind::DeviceError)).with_context(|| {
                    format!("IDE PIO write failed at LBA {lba} for {sectors} sectors")
                });
            }
        }
        Ok(DriverStep::Complete)
    }
}

impl DeviceFlush for IdePdoIo {
    #[request_handler]
    async fn handler<'req, 'data, 'b>(
        pdo: &Arc<DeviceObject>,
        _req: &'b mut Flush,
    ) -> Result<DriverStep, KernelError> {
        let cdx = match pdo.try_devext::<ChildExt>() {
            Ok(x) => x,
            Err(_) => {
                return Err(error(DriverErrorKind::NoSuchDevice))
                    .with_context(|| "controlling an IDE PDO without IDE child state");
            }
        };

        if !cdx.present.load(Ordering::Acquire) {
            return Err(error(DriverErrorKind::NoSuchDevice))
                .with_context(|| "controlling an IDE disk that is no longer present");
        }

        let parent: Arc<DeviceObject> = match cdx.parent_device.upgrade() {
            Some(p) => p,
            None => {
                return Err(error(DriverErrorKind::NoSuchDevice))
                    .with_context(|| "controlling an IDE disk whose controller was removed");
            }
        };

        let dx = match parent.try_devext::<DevExt>() {
            Ok(dx) => dx,
            Err(_) => {
                return Err(error(DriverErrorKind::NoSuchDevice))
                    .with_context(|| "controlling an IDE disk whose controller state is missing");
            }
        };

        let irq = dx.irq();
        let mut ctrl = dx.controller.lock().await;
        let dh = cdx.dh.load(Ordering::Acquire);
        if !wait_status_async(&mut ctrl.ports, irq, AtaCondition::Selectable).await {
            return Err(error(DriverErrorKind::DeviceError));
        }
        unsafe { ctrl.ports.drive_head.write(dh) };
        io_wait_400ns(&mut ctrl.ports.alternative_command);
        if !wait_status_async(&mut ctrl.ports, irq, AtaCondition::Ready).await {
            return Err(error(DriverErrorKind::DeviceError));
        }
        unsafe { ctrl.ports.command.write(ATA_CMD_FLUSH_CACHE) };
        let ok = wait_status_async(&mut ctrl.ports, irq, AtaCondition::NotBusy).await
            && unsafe { ctrl.ports.command.read() } & ATA_SR_ERR == 0;
        if ok {
            Ok(DriverStep::Complete)
        } else {
            Err(error(DriverErrorKind::DeviceError)).with_context(|| "flushing the IDE disk cache")
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    driver.set_device_add(ide_device_add);
    Ok(())
}

pub extern "C" fn ide_device_add(
    _driver: &Arc<DriverObject>,
    dev_init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    let mut vt = PnpOps::new();
    vt.remove = Some(ide_remove);
    vt.force_remove = Some(ide_force_remove);

    vt.init_complete = Some(ide_init_complete);
    vt.query_device_relations = Some(ide_pnp_query_devrels);

    let init = DeviceInit::with_pnp(Some(vt));
    *dev_init = init;

    dev_init.set_dev_ext_from(DevExt::new(0x1F0, 0x3F4));

    Ok(DriverStep::Complete)
}

#[request_handler]
async fn ide_init_complete<'req, 'data, 'b>(
    dev: &Arc<DeviceObject>,
    req: &'b mut InitComplete,
) -> Result<DriverStep, KernelError> {
    let proto = match PciClient::open_lower(dev) {
        Ok(proto) => Some(proto),
        Err(DriverErrorKind::NoSuchDevice) => None,
        Err(error_kind) => {
            return Err(error(error_kind))
                .with_context(|| "opening the lower PCI protocol for an IDE controller");
        }
    };

    let use_pci_resources = if proto.is_some() {
        true
    } else {
        match send_next_lower(
            Arc::clone(dev),
            &mut QueryResources {
                resources: ResourceSet::default(),
            },
        )
        .await
        {
            Ok(_) => true,
            Err(err) if err.kind() == ErrorKind::Driver(DriverErrorKind::NoSuchDevice) => false,
            Err(err) => {
                return Err(err)
                    .with_context(|| "querying resources from the next lower IDE device");
            }
        }
    };

    if use_pci_resources {
        let bars = parse_ide_bars(proto.as_ref())?;

        let dx = dev.try_devext::<DevExt>().expect("ide: FDO DevExt missing");

        let cb = bars.cmd;
        let ctl = bars.ctl;
        let alt = ctl.wrapping_add(2);

        {
            let mut ctrl = dx.controller.lock().await;
            ctrl.ports = Ports::new(cb, alt);
        }

        let irq_handle = if let Some(gsi) = bars.gsi {
            bind_wired_interrupt(
                HardwareInterruptId(gsi),
                InterruptTrigger::Level,
                IrqHandler::Split {
                    hard: ide_isr,
                    soft: ide_signal_interrupt,
                },
                cb as usize,
            )
        } else {
            None
        };

        if let Some(handle) = irq_handle {
            if let Err(kind) = handle.set_device(dev) {
                handle.unregister();
                return Err(error(kind));
            }
            dx.irq_handle.call_once(|| handle);
        }

        {
            let mut ctrl = dx.controller.lock().await;
            unsafe {
                ctrl.ports.control.write(0x00);
            }
        }

        dx.present.store(true, Ordering::Release);
        dx.enumerated.store(false, Ordering::Release);
    } else {
        let dx = dev.try_devext::<DevExt>().expect("ide: FDO DevExt missing");
        dx.present.store(true, Ordering::Release);
        dx.enumerated.store(false, Ordering::Release);
    }

    Ok(DriverStep::Continue)
}

#[request_handler]
async fn ide_pnp_query_devrels<'req, 'data, 'b>(
    dev: &Arc<DeviceObject>,
    req: &'b mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    let relation = req.relation;

    if relation == DeviceRelationType::BusRelations {
        ide_enumerate_bus(dev).await?;
        return Ok(DriverStep::Complete);
    }

    Ok(DriverStep::Continue)
}

async fn ide_enumerate_bus(parent: &Arc<DeviceObject>) -> Result<(), KernelError> {
    let dx = parent
        .try_devext::<DevExt>()
        .expect("ide: FDO DevExt missing");

    if dx.enumerated.load(Ordering::Acquire) || !dx.present.load(Ordering::Acquire) {
        return Ok(());
    }

    let mut ctrl = dx.controller.lock_blocking();
    let master_words = ata_identify_words_sync(&mut ctrl.ports, 0xE0);
    let slave_words = ata_identify_words_sync(&mut ctrl.ports, 0xF0);
    drop(ctrl);

    if let Some(words) = master_words {
        create_child_pdo(parent, 0, 0, words).await?;
    }

    if let Some(words) = slave_words {
        create_child_pdo(parent, 0, 1, words).await?;
    }

    dx.enumerated.store(true, Ordering::Release);
    Ok(())
}

async fn create_child_pdo(parent: &Arc<DeviceObject>, channel: u8, drive: u8, words: [u16; 256]) -> Result<(), KernelError> {
    let dh = if drive == 0 { 0xE0 } else { 0xF0 };

    let (hardware, compatible) = {
        let model = id_string(&words[27..=46]);
        let fw = id_string(&words[23..=26]);

        let mut hw = vec![];

        if !model.is_empty() && !fw.is_empty() {
            hw.push(format!("IDE\\Disk{model}_{fw}"));
        } else if !model.is_empty() {
            hw.push(format!("IDE\\Disk{model}"));
        }

        hw.push(format!("IDE\\Disk&DRV_{:02}", drive));

        (hw, vec!["IDE\\Disk".into(), "GenDisk".into()])
    };

    let class = Some("disk".to_string());
    let parent_dn = parent.devnode().unwrap();

    let ids = DeviceIds {
        hardware,
        compatible,
    };

    let short_name = format!("IDE_Disk_{}_{}", channel, drive);
    let instance = format!("{}\\IDE\\DRV_{:02}", parent.devnode().ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?.instance_path, drive);

    create_child_with_init(
        parent, short_name, instance, ids, class,
        async {
            let mut pvt = PnpOps::new();
            pvt.remove = Some(ide_remove);
            pvt.force_remove = Some(ide_force_remove);
            pvt.query_id = Some(ide_pdo_query_id);
            pvt.start_device = Some(ide_pdo_start);
            pvt.register_dma_backing = Some(ide_pdo_register_dma_backing);

            let mut child_init = DeviceInit::with_pnp(Some(pvt));

            child_init.ops.register::<DeviceReadOp, IdePdoIo>();
            child_init.ops.register::<DeviceWriteOp, IdePdoIo>();
            child_init.ops.register::<DeviceFlushOp, IdePdoIo>();

            child_init.set_dev_ext_from(ChildExt {
                parent_device: Arc::downgrade(parent),
                dh: AtomicU8::new(dh),
                present: AtomicBool::new(true),
                disk_info: disk_info_from_identify(&words),
            });
            Ok(child_init)
        },
    ).await?;
    Ok(())
}

#[request_handler]
async fn ide_pdo_register_dma_backing<'req, 'data, 'b>(
    dev: &Arc<DeviceObject>,
    req: &'b mut RegisterDmaBacking<'data>,
) -> Result<DriverStep, KernelError> {
    let child = dev.try_devext::<ChildExt>().map_err(|_| error(DriverErrorKind::NoSuchDevice))?;
    if !child.present.load(Ordering::Acquire) {
        return Err(error(DriverErrorKind::NoSuchDevice));
    }
    req.backing.ensure_available()
        .map_err(|_| error(DriverErrorKind::InvalidParameter))?;
    Ok(DriverStep::Complete)
}

#[derive(Default, Clone, Copy)]
struct IdeBars {
    cmd: u16,
    ctl: u16,
    gsi: Option<u32>,
}

fn parse_ide_bars(proto: Option<&PciClient>) -> Result<IdeBars, KernelError> {
    let mut bars = IdeBars::default();

    if let Some(proto) = proto {
        for i in 0..6 {
            if let Some(b) = proto.get_bar(i)? {
                if b.kind != BarKind::Io {
                    continue;
                }
                match i {
                    0 => bars.cmd = b.base as u16,
                    1 => bars.ctl = b.base as u16,
                    4 => {}
                    _ => {
                        if bars.cmd == 0 && (b.size == 8 || b.size == 16) {
                            bars.cmd = b.base as u16;
                        } else if bars.ctl == 0 && (b.size == 4 || b.size == 2) {
                            bars.ctl = b.base as u16;
                        }
                    }
                }
            }
        }
        bars.gsi = proto.get_gsi()?.map(|x| x as u32);
    }

    if bars.cmd == 0 {
        bars.cmd = 0x1F0;
        bars.ctl = 0x3F4;
    }
    Ok(bars)
}

fn id_string(words: &[u16]) -> String {
    let mut bytes: Vec<u8> = Vec::with_capacity(words.len() * 2);

    for &w in words {
        bytes.push((w >> 8) as u8);
        bytes.push((w & 0xFF) as u8);
    }

    let s = from_utf8(&bytes)
        .unwrap_or("")
        .trim_matches(|c| c == '\0' || c == ' ');

    let mut out = String::with_capacity(s.len());
    let mut last_ws = false;

    for ch in s.chars() {
        let ws = ch.is_ascii_whitespace();

        if ws {
            if !last_ws {
                out.push('_');
            }
        } else if ch.is_ascii_graphic() {
            out.push(ch);
        }

        last_ws = ws;
    }

    while out.starts_with('_') {
        out.remove(0);
    }

    while out.ends_with('_') {
        out.pop();
    }

    out
}

fn ata_identify_words_sync(ports: &mut Ports, dh: u8) -> Option<[u16; 256]> {
    if !wait_status_sync(ports, AtaCondition::Selectable, TIMEOUT_MS) {
        return None;
    }

    unsafe {
        ports.drive_head.write(dh);
    }

    io_wait_400ns(&mut ports.control);

    unsafe {
        ports.command.write(ATA_CMD_IDENTIFY);
    }

    if matches!(unsafe { ports.command.read() }, 0 | 0xff)
        || !wait_status_sync(ports, AtaCondition::Data, TIMEOUT_MS)
    {
        return None;
    }

    let mut words = [0u16; 256];

    for i in 0..256 {
        words[i] = unsafe { ports.data.read() };
    }

    Some(words)
}

async fn ata_pio_read_phys_async(
    ctrl: &mut ControllerState,
    irq: Option<&IrqHandle>,
    dh: u8,
    mut lba: u32,
    mut sectors: u32,
    mut out: PhysCursor<'_, FromDevice>,
) -> bool {
    let p = &mut ctrl.ports;

    while sectors > 0 {
        let Some(chunk) = ata_issue_pio(p, irq, dh, lba, sectors, ATA_CMD_READ_SECTORS).await
        else {
            return false;
        };

        for _ in 0..chunk {
            if !wait_status_async(p, irq, AtaCondition::Data).await {
                return false;
            }

            let st = unsafe { p.command.read() };

            if (st & ATA_SR_DRQ) == 0 {
                return false;
            }

            for _ in 0..256 {
                let word: u16 = unsafe { p.data.read() };

                if !out.write_u16_le(word) {
                    return false;
                }
            }
        }

        lba = lba.wrapping_add(chunk);
        sectors -= chunk;
    }

    true
}

async fn ata_pio_write_phys_async(
    ctrl: &mut ControllerState,
    irq: Option<&IrqHandle>,
    dh: u8,
    mut lba: u32,
    mut sectors: u32,
    mut data: PhysCursor<'_, ToDevice>,
) -> bool {
    let p = &mut ctrl.ports;

    while sectors > 0 {
        let Some(chunk) = ata_issue_pio(p, irq, dh, lba, sectors, ATA_CMD_WRITE_SECTORS).await
        else {
            return false;
        };

        for sec_idx in 0..chunk {
            if sec_idx == 0 {
                if !wait_drq_poll_brief(p) {
                    return false;
                }
            } else if !wait_status_async(p, irq, AtaCondition::Data).await {
                return false;
            }

            for _ in 0..256 {
                let Some(word) = data.read_u16_le() else {
                    return false;
                };

                unsafe {
                    p.data.write(word);
                }
            }
        }

        lba = lba.wrapping_add(chunk);
        sectors -= chunk;
    }

    if !wait_status_async(p, irq, AtaCondition::NotBusy).await {
        return false;
    }

    unsafe {
        p.command.write(ATA_CMD_FLUSH_CACHE);
    }

    wait_status_async(p, irq, AtaCondition::NotBusy).await
        && unsafe { p.command.read() } & ATA_SR_ERR == 0
}

async fn ata_issue_pio(
    ports: &mut Ports,
    irq: Option<&IrqHandle>,
    drive_head: u8,
    lba: u32,
    sectors: u32,
    command: u8,
) -> Option<u32> {
    let chunk = min(sectors, 256);
    if !wait_status_async(ports, irq, AtaCondition::Selectable).await {
        return None;
    }
    unsafe {
        ports
            .drive_head
            .write((drive_head & 0xF0) | ((lba >> 24) as u8 & 0x0F));
    }
    io_wait_400ns(&mut ports.control);
    if !wait_status_async(ports, irq, AtaCondition::Ready).await {
        return None;
    }
    unsafe {
        ports
            .sector_count
            .write(if chunk == 256 { 0 } else { chunk as u8 });
        ports.lba_lo.write((lba & 0xFF) as u8);
        ports.lba_mid.write(((lba >> 8) & 0xFF) as u8);
        ports.lba_hi.write(((lba >> 16) & 0xFF) as u8);
        ports.command.write(command);
    }
    Some(chunk)
}

fn disk_info_from_identify(words: &[u16; 256]) -> DiskInfo {
    let lba48: u64 = ((words[103] as u64) << 48)
        | ((words[102] as u64) << 32)
        | ((words[101] as u64) << 16)
        | (words[100] as u64);
    let lba28: u64 = ((words[61] as u64) << 16) | (words[60] as u64);
    let total_lbas = (if lba48 != 0 { lba48 } else { lba28 }).min(1 << 28);
    let logical = 512u32;
    let total_bytes = total_lbas.saturating_mul(logical as u64);

    DiskInfo {
        logical_block_size: logical,
        physical_block_size: 0,
        total_logical_blocks: total_lbas,
        total_bytes_low: total_bytes,
        total_bytes_high: 0,
        read_only: false,
    }
}

fn io_wait_400ns(alt: &mut Port<u8>) {
    unsafe {
        let _ = alt.read();
        let _ = alt.read();
        let _ = alt.read();
        let _ = alt.read();
    }
}

#[derive(Clone, Copy)]
enum AtaCondition {
    Selectable,
    NotBusy,
    Ready,
    Data,
}

impl AtaCondition {
    fn evaluate(self, status: u8) -> Option<bool> {
        if status == 0xff {
            return Some(matches!(self, Self::Selectable));
        }
        if status & ATA_SR_BSY != 0 {
            return None;
        }
        match self {
            Self::Selectable => (status & ATA_SR_DRQ == 0).then_some(true),
            Self::NotBusy => Some(true),
            Self::Ready => (status & ATA_SR_DRDY != 0).then_some(true),
            Self::Data if status & ATA_SR_ERR != 0 => Some(false),
            Self::Data => (status & ATA_SR_DRQ != 0).then_some(true),
        }
    }
}

fn wait_status_sync(ports: &mut Ports, condition: AtaCondition, timeout_ms: u64) -> bool {
    let clock = KernelStopwatch::start();
    let timeout = Duration::from_millis(timeout_ms);
    loop {
        if let Some(ready) = condition.evaluate(unsafe { ports.command.read() }) {
            return ready;
        }
        if clock.elapsed() >= timeout {
            return false;
        }
        wait_duration(Duration::from_millis(1));
    }
}

async fn wait_status_async(
    ports: &mut Ports,
    irq: Option<&IrqHandle>,
    condition: AtaCondition,
) -> bool {
    let Some(handle) = irq else {
        return wait_status_sync(ports, condition, TIMEOUT_MS);
    };
    loop {
        if let Some(ready) = condition.evaluate(unsafe { ports.command.read() }) {
            return ready;
        }
        if !irq_wait_ok(handle.wait(IrqMeta::new()).await) {
            return false;
        }
    }
}

fn wait_drq_poll_brief(ports: &mut Ports) -> bool {
    for _ in 0..1000u32 {
        let s = unsafe { ports.command.read() };

        if (s & ATA_SR_BSY) == 0 && (s & ATA_SR_DRQ) != 0 {
            return true;
        }

        if (s & ATA_SR_ERR) != 0 {
            return false;
        }
    }

    false
}

#[request_handler]
pub async fn ide_pdo_query_id<'req, 'data, 'b>(
    pdo: &Arc<DeviceObject>,
    req: &'b mut QueryId,
) -> Result<DriverStep, KernelError> {
    match req.id_type {
        QueryIdType::HardwareIds | QueryIdType::CompatibleIds => {
            req.ids.push("IDE\\Disk".into());
            req.ids.push("GenDisk".into());
        }
        QueryIdType::DeviceId => {
            req.ids.push("IDE\\Disk".into());
        }
        QueryIdType::InstanceId => {
            req.ids.push(
                pdo.devnode()
                    .unwrap()
                    .instance_path
                    .clone(),
            );
        }
    }

    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn ide_pdo_start<'req, 'data, 'b>(
    _pdo: &Arc<DeviceObject>,
    req: &'b mut StartDevice,
) -> Result<DriverStep, KernelError> {
    if let Some(dn) = _pdo.devnode() {
        DiskInfoClient::register_field::<ChildExt, _>(_pdo, |ext| &ext.disk_info)
            .and_then(|()| DiskInfoClient::activate(_pdo))
            .map_err(error)
            .with_context(|| "registering the IDE disk-info protocol")?;
        publish_stack_protocol::<DiskInfoClient>(&dn)
            .map_err(error)
            .with_context(|| "publishing the IDE disk-info protocol")?;
    }
    Ok(DriverStep::Complete)
}

#[lifecycle_handler]
async fn ide_remove(device: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    if let Ok(extension) = device.try_devext::<DevExt>() {
        let mut controller = extension.controller.lock().await;
        unsafe { controller.ports.control.write(2); }
        if let Some(handle) = extension.irq() { handle.unregister(); }
        extension.present.store(false, Ordering::Release);
    } else if let Ok(extension) = device.try_devext::<ChildExt>() {
        extension.present.store(false, Ordering::Release);
    }
    Ok(())
}

#[lifecycle_handler]
async fn ide_force_remove(device: &Arc<DeviceObject>, _cause: &RemovalCause) -> Result<(), KernelError> {
    if let Ok(extension) = device.try_devext::<DevExt>() {
        extension.present.store(false, Ordering::Release);
        if let Some(handle) = extension.irq() { handle.unregister(); }
    } else if let Ok(extension) = device.try_devext::<ChildExt>() {
        extension.present.store(false, Ordering::Release);
    }
    Ok(())
}
