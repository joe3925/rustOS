#![no_std]
#![no_main]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]
#![feature(likely_unlikely)]
use kernel_api::lifecycle_handler;
use kernel_api::pnp::{RemovalCause, RemovalError};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use alloc::{format, vec};
use core::hint::cold_path;
use core::num::NonZeroU32;
#[cfg(not(test))]
use core::panic::PanicInfo;
use core::slice;
use kernel_api::kernel_types::storage::{BIOS_BOOT, EFI_SYSTEM, PartitionGeometry};
mod gpt;
use kernel_api::device::{
    DevNode, DeviceInit, DeviceObject, DriverObject, open_public_protocol, publish_stack_protocol,
    register_protocol,
};
use kernel_api::error::{DriverErrorKind, KernelError, ResultErrorContext, error};
use kernel_api::kernel_types::dma::{
    FromDevice, IoBuffer, IoBufferBacking, IoBufferBackingConfig, IoBufferBackingDesc,
};
use kernel_api::kernel_types::guid_to_string;
use kernel_api::kernel_types::io::{
    DeviceFlush, DeviceFlushDirty, DeviceFlushDirtyOp, DeviceFlushOp, DeviceRead, DeviceReadOp,
    DeviceWrite, DeviceWriteOp, DiskInfo, PartitionInfo,
};
use kernel_api::kernel_types::pnp::DeviceIds;
use kernel_api::kernel_types::protocol::disk::{
    DiskInfoProtocol, DiskInfoProtocolVTable, PartitionInfoProtocol, PartitionInfoProtocolVTable,
};
use kernel_api::kernel_types::request::IoctlData;
use kernel_api::pnp::io::{send_next_lower, send_to_stack_top};
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, InitComplete, PnpOp, PnpOps, QueryDeviceRelations,
    RegisterDmaBacking, StartDevice, pnp,
    create_child_with_init,
};
use kernel_api::request::{DeviceControl, Flush, FlushDirty, Read, Write};
use kernel_api::request_handler;
#[cfg(not(test))]
use kernel_api::util::panic_common;
use kernel_sync::locks::AsyncMutex;
use spin::Once;

extern crate alloc;

static MOD_NAME: &str = option_env!("CARGO_PKG_NAME").unwrap_or(module_path!());

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}

const IOCTL_DRIVE_IDENTIFY: u32 = 0xB000_0004;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    driver.set_device_add(partmgr_device_add);
    Ok(())
}

pub extern "C" fn partmgr_device_add(
    _driver: &Arc<DriverObject>,
    init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    init.set_dev_ext_default::<PartMgrExt>();

    let mut pnp = PnpOps::new();
    pnp.remove = Some(part_remove);
    pnp.force_remove = Some(part_force_remove);
    pnp.init_complete.set(partmgr_init_complete);
    pnp.query_device_relations.set(partmgr_pnp_query_devrels);
    init.pnp_ops = Some(pnp);

    Ok(DriverStep::Complete)
}

#[repr(C)]
struct PartMgrExt {
    enumerated: AsyncMutex<bool>,
    disk_info: Once<DiskInfo>,
}

impl Default for PartMgrExt {
    fn default() -> Self {
        Self {
            enumerated: AsyncMutex::new(false),
            disk_info: Once::new(),
        }
    }
}

#[inline]
pub fn ext<'a, T: 'static>(dev: &'a Arc<DeviceObject>) -> &'a T {
    dev.try_devext().expect("Failed to get partmgr dev ext")
}

#[repr(C)]
struct PartDevExt {
    geometry: PartitionGeometry,
    part: PartitionInfo,
    parent: Weak<DevNode>,
}

struct PartitionPdoIo;

fn validate_partition_batch(
    requests: impl Iterator<Item = (u64, usize, bool, Option<usize>)>,
    geometry: PartitionGeometry,
) -> Result<(), DriverErrorKind> {
    for (offset, len, no_buffer, buffer_len) in requests {
        if len == 0 {
            continue;
        }
        if !no_buffer {
            let Some(buffer_len) = buffer_len else {
                return Err(DriverErrorKind::InvalidParameter);
            };
            if buffer_len < len {
                return Err(DriverErrorKind::InvalidParameter);
            }
        }
        geometry
            .translate(offset, len as u64)
            .ok_or(DriverErrorKind::InvalidParameter)?;
        let block_size = u64::from(geometry.block_size().get());
        if offset % block_size != 0 || !(len as u64).is_multiple_of(block_size) {
            return Err(DriverErrorKind::InvalidParameter);
        }
    }
    Ok(())
}

impl DeviceRead for PartitionPdoIo {
    #[request_handler]
    async fn handler<'req, 'data, 'b>(
        device: &Arc<DeviceObject>,
        request: &'b mut [Read<'data>],
    ) -> Result<DriverStep, KernelError> {
        let dx = ext::<PartDevExt>(&device);

        {
            let body = &request;
            if let Err(kind) = validate_partition_batch(
                body.iter().map(|read| {
                    (
                        read.offset,
                        read.len,
                        read.no_buffer,
                        read.buffer.as_ref().map(|buffer| buffer.len()),
                    )
                }),
                dx.geometry,
            ) {
                cold_path();
                return Err(error(kind));
            }
        }

        for read in request.iter_mut() {
            read.offset = dx
                .geometry
                .translate(read.offset, read.len as u64)
                .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
        }

        send_to_stack_top(dx.parent.clone(), request)
            .await
            .with_context(|| "forwarding a partition read to the parent disk")
    }
}

impl DeviceWrite for PartitionPdoIo {
    #[request_handler]
    async fn handler<'req, 'data, 'b>(
        device: &Arc<DeviceObject>,
        request: &'b mut [Write<'data>],
    ) -> Result<DriverStep, KernelError> {
        let dx = ext::<PartDevExt>(&device);

        {
            let body = &request;
            if let Err(kind) = validate_partition_batch(
                body.iter().map(|write| {
                    (
                        write.offset,
                        write.len,
                        write.no_buffer,
                        write.buffer.as_ref().map(|buffer| buffer.len()),
                    )
                }),
                dx.geometry,
            ) {
                cold_path();
                return Err(error(kind));
            }
        }

        for write in request.iter_mut() {
            write.offset = dx
                .geometry
                .translate(write.offset, write.len as u64)
                .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
        }

        send_to_stack_top(dx.parent.clone(), request)
            .await
            .with_context(|| "forwarding a partition write to the parent disk")
    }
}
impl DeviceFlush for PartitionPdoIo {
    #[request_handler]
    async fn handler<'req, 'b>(
        device: &Arc<DeviceObject>,
        request: &'b mut Flush,
    ) -> Result<DriverStep, KernelError> {
        let dx = ext::<PartDevExt>(&device);
        send_to_stack_top(dx.parent.clone(), request)
            .await
            .with_context(|| "forwarding a partition flush to the parent disk")
    }
}

impl DeviceFlushDirty for PartitionPdoIo {
    #[request_handler]
    async fn handler<'req, 'b>(
        device: &Arc<DeviceObject>,
        request: &'b mut FlushDirty,
    ) -> Result<DriverStep, KernelError> {
        let dx = ext::<PartDevExt>(&device);
        send_to_stack_top(dx.parent.clone(), request)
            .await
            .with_context(|| "forwarding a dirty partition flush to the parent disk")
    }
}

#[request_handler]
async fn partmgr_pdo_start<'req, 'data, 'b>(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &'b mut StartDevice,
) -> Result<DriverStep, KernelError> {
    let dn = dev
        .devnode()
        .ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;
    register_protocol::<PartitionInfoProtocol>(dev, &PARTITION_INFO_VTABLE)
        .map_err(error)
        .with_context(|| "registering the partition information protocol")?;
    publish_stack_protocol::<PartitionInfoProtocol>(&dn)
        .map_err(error)
        .with_context(|| "publishing the partition information protocol")?;
    Ok(DriverStep::Continue)
}

#[request_handler]
pub async fn partition_pdo_register_dma_backing<'req, 'data, 'b>(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    request: &'b mut RegisterDmaBacking<'data>,
) -> Result<DriverStep, KernelError> {
    let dx = ext::<PartDevExt>(&device);

    pnp::send_to_stack_top(dx.parent.clone(), request)
        .await
        .with_context(|| "registering partition DMA backing with the parent disk")
}
#[request_handler]
pub async fn partmgr_init_complete<'req, 'data, 'b>(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &'b mut InitComplete,
) -> Result<DriverStep, KernelError> {
    let dx = ext::<PartMgrExt>(&dev);

    let devnode = dev.devnode().unwrap();
    let proto = match open_public_protocol::<DiskInfoProtocol>(dev, &devnode) {
        Ok(p) => p,
        Err(kind) => {
            cold_path();
            return Err(error(kind).with_context("opening the disk information protocol"));
        }
    };

    let di = match proto.query() {
        Ok(di) => di,
        Err(e) => {
            cold_path();
            return Err(e.with_context("querying disk information"));
        }
    };

    dx.disk_info.call_once(|| di);

    Ok(DriverStep::Continue)
}

async fn read_from_lower_async(
    dev: &Arc<DeviceObject>,
    offset: u64,
    len: usize,
) -> Result<Box<[u8]>, KernelError> {
    let mut data = Vec::new();
    data.try_reserve_exact(len)
        .map_err(|_| error(DriverErrorKind::InsufficientResources))?;
    data.resize(len, 0u8);
    let io_buf = IoBufferBacking::new(
        IoBufferBackingDesc::SliceMut(&mut data),
        IoBufferBackingConfig::default(),
    )
    .map_err(|_| error(DriverErrorKind::InsufficientResources))?;
    let mut child_req = Read::new(
        offset,
        len,
        false,
        Some(
            io_buf
                .create_from_device(0, len)
                .map_err(|_| error(DriverErrorKind::InsufficientResources))?,
        ),
    );
    let result = send_next_lower(Arc::clone(dev), slice::from_mut(&mut child_req))
        .await
        .with_context(|| "reading partition metadata from the lower disk");

    drop(child_req);
    drop(io_buf);
    result?;
    Ok(data.into_boxed_slice())
}

#[request_handler]
pub async fn partmgr_pnp_query_devrels<'req, 'data, 'b>(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    request: &'b mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    let relation = request.relation;
    if relation != DeviceRelationType::BusRelations {
        return Err(error(DriverErrorKind::NotImplemented));
    }

    let pmx = ext::<PartMgrExt>(&device);

    let Some(di) = pmx.disk_info.get() else {
        return Ok(DriverStep::Continue);
    };

    let mut enumerated = pmx.enumerated.lock().await;
    if *enumerated {
        return Ok(DriverStep::Continue);
    }

    let sec_sz_u32 = di.logical_block_size;
    if sec_sz_u32 == 0 {
        return Err(error(DriverErrorKind::InvalidParameter));
    }
    let sec_sz = sec_sz_u32 as usize;
    let hdr_bytes = read_from_lower_async(&device, sec_sz as u64, sec_sz).await?;

    if hdr_bytes.get(..8) != Some(b"EFI PART") {
        *enumerated = true;
        return Ok(DriverStep::Continue);
    }
    let header = gpt::Header::decode(&hdr_bytes, di)
        .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
    let entries = read_from_lower_async(&device, header.table_offset, header.read_bytes).await?;
    let partitions = header
        .partitions(&entries)
        .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
    let hdr = header.raw;

    let parent_dn = match device.devnode() {
        Some(dn) => dn,
        None => {
            return Err(error(DriverErrorKind::DeviceNotReady));
        }
    };

    let disk_guid_s = guid_to_string(&hdr.disk_guid);

    let mut idx: u32 = 0;
    for e in partitions {
        if e.partition_type_guid == [0; 16] {
            continue;
        }
        idx += 1;
        let ptype = e.partition_type_guid;
        if ptype == EFI_SYSTEM || ptype == BIOS_BOOT {
            continue;
        }

        let name = format!("Partition{}", idx);
        let inst = format!("STOR\\PARTITION\\{}\\{:04}", disk_guid_s, idx);
        let ids = DeviceIds {
            hardware: vec!["STOR\\Partition".into(), "STOR\\Partition\\GPT".into()],
            compatible: vec!["STOR\\Partition".into()],
        };

        create_child_with_init(
            device,
            name,
            inst,
            ids,
            Some("DiskPartition".into()),
            async {
                let mut child_init = DeviceInit::new();
                child_init.ops.register::<DeviceReadOp, PartitionPdoIo>();
                child_init.ops.register::<DeviceWriteOp, PartitionPdoIo>();
                child_init.ops.register::<DeviceFlushOp, PartitionPdoIo>();
                child_init
                    .ops
                    .register::<DeviceFlushDirtyOp, PartitionPdoIo>();

                let mut pnp_vt = PnpOps::new();
                pnp_vt.remove = Some(part_remove);
                pnp_vt.force_remove = Some(part_force_remove);
                pnp_vt.start_device.set(partmgr_pdo_start);
                pnp_vt
                    .register_dma_backing
                    .set(partition_pdo_register_dma_backing);
                child_init.pnp_ops = Some(pnp_vt);
                let geometry = PartitionGeometry::from_lbas(
                    e.first_lba,
                    e.last_lba,
                    NonZeroU32::new(sec_sz_u32).ok_or_else(|| error(DriverErrorKind::InvalidParameter))?,
                )
                .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
                child_init.set_dev_ext_from(PartDevExt {
                    geometry,
                    parent: Arc::downgrade(&parent_dn),
                    part: PartitionInfo {
                        disk: *di,
                        gpt_header: Some(hdr),
                        gpt_entry: Some(e),
                    },
                });
                Ok(child_init)
            },
        ).await?;
    }
    *enumerated = true;
    Ok(DriverStep::Continue)
}

extern "C" fn part_partition_info(
    device: &Arc<DeviceObject>,
) -> Result<PartitionInfo, KernelError> {
    let dx = ext::<PartDevExt>(device);
    Ok(dx.part.clone())
}
const PARTITION_INFO_VTABLE: PartitionInfoProtocolVTable = PartitionInfoProtocolVTable::new(part_partition_info);

#[lifecycle_handler]
async fn part_remove(_dev: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    Ok(())
}

#[lifecycle_handler]
async fn part_force_remove(_dev: &Arc<DeviceObject>, _cause: &RemovalCause) -> Result<(), KernelError> {
    Ok(())
}
