#![no_std]
#![no_main]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]
#![feature(likely_unlikely)]
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use alloc::{format, vec};
use core::hint::cold_path;
use core::num::NonZeroU32;
#[cfg(not(test))]
use core::panic::PanicInfo;
use core::slice;
use kernel_api::kernel_types::storage::{BIOS_BOOT, EFI_SYSTEM, PartitionGeometry};
use kernel_api::lifecycle_handler;
use kernel_api::pnp::{RemovalCause, RemovalError};
mod gpt;
use kernel_api::device::{
    DevNode, DeviceInit, DeviceObject, DriverObject, Protocol, publish_stack_protocol,
};
use kernel_api::error::{DriverErrorKind, FileErrorKind, KernelError, ResultErrorContext, error};
use kernel_api::kernel_types::dma::{IoBufferBacking, IoBufferBackingConfig, IoBufferBackingDesc};
use kernel_api::kernel_types::guid_to_string;
use kernel_api::kernel_types::io::{
    DeviceControlHandler, DeviceControlOp, DeviceFlush, DeviceFlushDirty, DeviceFlushDirtyOp,
    DeviceFlushOp, DeviceRead, DeviceReadOp, DeviceWrite, DeviceWriteOp, DiskInfo, PartitionInfo,
};
use kernel_api::kernel_types::pnp::DeviceIds;
use kernel_api::pnp::io::{send_next_lower, send_to_stack_top};
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, InitComplete, PnpOps, QueryDeviceRelations, RegisterDmaBacking,
    StartDevice, create_child_with_init, pnp,
};
use kernel_api::protocol::disk::{
    DiskInfoClient, DiskInfoProtocol, PartitionInfoClient, PartitionInfoProtocol,
};
use kernel_api::reg::{get_system_partition, is_setup_boot, system_volume_read_only};
use kernel_api::request::{
    DeviceControl, DiskRequestMetadata, DiskRequestPolicy, Flush, FlushDirty, Read, Write,
};
use kernel_api::request_handler;
#[cfg(not(test))]
use kernel_api::util::panic_common;
use kernel_sync::locks::AsyncMutex;
use spin::Once;
use user_types::device::storage::{
    DISK_READ_ONLY, DISK_SOURCE, DiskTransfer, IOCTL_DISK_FLUSH, IOCTL_DISK_INFO, IOCTL_DISK_READ,
    IOCTL_DISK_WRITE, MAX_DISK_TRANSFER, PHYSICAL_DISK_INTERFACE, PhysicalDiskInfo,
};
use user_types::object::ObjectRights;

extern crate alloc;

static MOD_NAME: &str = option_env!("CARGO_PKG_NAME").unwrap_or(module_path!());

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}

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
    if unsafe { is_setup_boot() } {
        init.ops.register::<DeviceControlOp, PhysicalDiskIo>();
        init.publish_interface(
            PHYSICAL_DISK_INTERFACE,
            &[
                (IOCTL_DISK_INFO, ObjectRights::OBSERVE),
                (IOCTL_DISK_READ, ObjectRights::CONFIGURE),
                (IOCTL_DISK_WRITE, ObjectRights::CONFIGURE),
                (IOCTL_DISK_FLUSH, ObjectRights::CONFIGURE),
            ],
        )
        .map_err(error)?;
    }

    let mut pnp = PnpOps::new();
    pnp.remove = Some(part_remove);
    pnp.force_remove = Some(part_force_remove);
    pnp.init_complete = Some(partmgr_init_complete);
    pnp.query_device_relations = Some(partmgr_pnp_query_devrels);
    init.pnp_ops = Some(pnp);

    Ok(DriverStep::Complete)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiskState {
    Pending,
    Offline,
    Mounted,
    Source,
}

struct PartMgrExt {
    state: AsyncMutex<DiskState>,
    disk_info: Once<DiskInfo>,
}

impl Default for PartMgrExt {
    fn default() -> Self {
        Self {
            state: AsyncMutex::new(DiskState::Pending),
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
    requests: impl Iterator<Item = DiskRequestMetadata>,
    geometry: PartitionGeometry,
) -> Result<(), DriverErrorKind> {
    for meta in requests {
        if meta.len == 0 {
            continue;
        }
        meta.validate_buffer(DiskRequestPolicy::AllowNoBuffer)
            .map_err(|_| DriverErrorKind::InvalidParameter)?;
        geometry
            .translate(meta.offset, meta.len as u64)
            .ok_or(DriverErrorKind::InvalidParameter)?;
        if !meta.is_aligned(geometry.block_size()) {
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
        validate_partition_batch(request.iter().map(Read::disk_metadata), dx.geometry)
            .map_err(error)?;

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
        if dx.part.disk.read_only {
            return Err(error(FileErrorKind::AccessDenied));
        }
        validate_partition_batch(request.iter().map(Write::disk_metadata), dx.geometry)
            .map_err(error)?;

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
    _req: &'b mut StartDevice,
) -> Result<DriverStep, KernelError> {
    let dn = dev
        .devnode()
        .ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;
    PartitionInfoClient::register_ext::<PartDevExt>(dev)
        .and_then(|()| PartitionInfoClient::activate(dev))
        .map_err(error)
        .with_context(|| "registering the partition information protocol")?;
    publish_stack_protocol::<PartitionInfoClient>(&dn)
        .map_err(error)
        .with_context(|| "publishing the partition information protocol")?;
    Ok(DriverStep::Continue)
}

#[request_handler]
pub async fn partition_pdo_register_dma_backing<'req, 'data, 'b>(
    device: &Arc<DeviceObject>,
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
    _req: &'b mut InitComplete,
) -> Result<DriverStep, KernelError> {
    let dx = ext::<PartMgrExt>(&dev);

    let devnode = dev.devnode().unwrap();
    let proto = match DiskInfoClient::open_public(dev, &devnode) {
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
) -> Result<Vec<u8>, KernelError> {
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
    send_next_lower(Arc::clone(dev), slice::from_mut(&mut child_req))
        .await
        .with_context(|| "reading sectors from the lower disk")?;

    if child_req.len != len {
        return Err(error(DriverErrorKind::DeviceError));
    }
    drop(child_req);
    drop(io_buf);
    Ok(data)
}

struct PhysicalDiskIo;

impl DeviceControlHandler for PhysicalDiskIo {
    #[request_handler]
    async fn handler(
        device: &Arc<DeviceObject>,
        request: &mut DeviceControl<'_>,
    ) -> Result<DriverStep, KernelError> {
        if !matches!(
            request.code,
            IOCTL_DISK_INFO | IOCTL_DISK_READ | IOCTL_DISK_WRITE | IOCTL_DISK_FLUSH
        ) {
            return send_next_lower(device.clone(), request).await;
        }
        let ext = ext::<PartMgrExt>(device);
        let state = ext.state.lock().await;
        let info = ext
            .disk_info
            .get()
            .ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;
        if *state == DiskState::Pending {
            return Err(error(DriverErrorKind::NoSuchDevice));
        }
        let writable = *state == DiskState::Offline && !info.read_only;
        if !writable && matches!(request.code, IOCTL_DISK_WRITE | IOCTL_DISK_FLUSH) {
            return Err(error(FileErrorKind::AccessDenied));
        }
        let invalid = || error(DriverErrorKind::InvalidParameter);
        let input = request.data.view::<Vec<u8>>().ok_or_else(invalid)?;
        let output = match request.code {
            IOCTL_DISK_INFO if input.is_empty() => {
                let mut flags = if writable { 0 } else { DISK_READ_ONLY };
                let guid = if *state == DiskState::Source {
                    flags |= DISK_SOURCE;
                    u128::from_le_bytes(*unsafe { get_system_partition() })
                } else {
                    0
                };
                PhysicalDiskInfo {
                    total_logical_blocks: info.total_logical_blocks,
                    logical_block_size: info.logical_block_size,
                    flags,
                    system_guid_low: guid as u64,
                    system_guid_high: (guid >> 64) as u64,
                }
                .to_le_bytes()
                .to_vec()
            }
            IOCTL_DISK_FLUSH if input.is_empty() => {
                send_next_lower(device.clone(), &mut Flush { should_block: true }).await?;
                Vec::new()
            }
            IOCTL_DISK_READ | IOCTL_DISK_WRITE => {
                let (header, data) = input.split_first_chunk().ok_or_else(invalid)?;
                let transfer = DiskTransfer::from_le_bytes(*header);
                let size = transfer.bytes as usize;
                let block = u64::from(info.logical_block_size);
                let offset = transfer.lba.checked_mul(block).ok_or_else(invalid)?;
                if !(1..=MAX_DISK_TRANSFER).contains(&size)
                    || !transfer.bytes.is_multiple_of(info.logical_block_size)
                    || offset.checked_add(size as u64).is_none()
                    || transfer
                        .lba
                        .checked_add(size as u64 / block)
                        .is_none_or(|end| end > info.total_logical_blocks)
                {
                    return Err(invalid());
                }
                if request.code == IOCTL_DISK_READ && data.is_empty() {
                    read_from_lower_async(device, offset, size).await?
                } else if request.code == IOCTL_DISK_WRITE && data.len() == size {
                    let backing = IoBufferBacking::new(
                        IoBufferBackingDesc::Slice(data),
                        IoBufferBackingConfig::default(),
                    )
                    .map_err(|_| error(DriverErrorKind::InsufficientResources))?;
                    let buffer = backing
                        .create_to_device(0, size)
                        .map_err(|_| error(DriverErrorKind::InsufficientResources))?;
                    let mut write = Write::new(offset, size, false, 0, Some(buffer));
                    send_next_lower(device.clone(), slice::from_mut(&mut write)).await?;
                    if write.len != size {
                        return Err(error(DriverErrorKind::DeviceError));
                    }
                    Vec::new()
                } else {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        };
        request.set_data_t(output);
        Ok(DriverStep::Complete)
    }
}

#[request_handler]
pub async fn partmgr_pnp_query_devrels<'req, 'data, 'b>(
    device: &Arc<DeviceObject>,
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

    let mut state = pmx.state.lock().await;
    if *state != DiskState::Pending {
        return Ok(DriverStep::Continue);
    }

    let sec_sz_u32 = di.logical_block_size;
    if sec_sz_u32 == 0 {
        return Err(error(DriverErrorKind::InvalidParameter));
    }
    let sec_sz = sec_sz_u32 as usize;
    let (system, read_only_boot, setup) = unsafe {
        (get_system_partition(), system_volume_read_only(), is_setup_boot())
    };
    let hdr_bytes = read_from_lower_async(&device, sec_sz as u64, sec_sz).await?;

    if hdr_bytes.get(..8) != Some(b"EFI PART") {
        *state = DiskState::Offline;
        return Ok(DriverStep::Continue);
    }
    let Some(header) = gpt::Header::decode(&hdr_bytes, di)
        .filter(|header| !setup || header.raw.num_partition_entries <= 4096)
    else {
        if setup {
            *state = DiskState::Offline;
            return Ok(DriverStep::Continue);
        }
        return Err(error(DriverErrorKind::InvalidParameter));
    };
    let entries = read_from_lower_async(&device, header.table_offset, header.read_bytes).await?;
    let Some(partitions) = header.partitions(&entries) else {
        if setup {
            *state = DiskState::Offline;
            return Ok(DriverStep::Continue);
        }
        return Err(error(DriverErrorKind::InvalidParameter));
    };
    let hdr = header.raw;

    let parent_dn = match device.devnode() {
        Some(dn) => dn,
        None => {
            return Err(error(DriverErrorKind::DeviceNotReady));
        }
    };

    let disk_guid_s = guid_to_string(&hdr.disk_guid);
    let mut next = DiskState::Offline;
    let mut idx: u32 = 0;
    for e in partitions {
        if e.partition_type_guid == [0; 16] {
            continue;
        }
        idx += 1;
        let ptype = e.partition_type_guid;
        let is_system = e.unique_partition_guid == *system;
        if ptype == BIOS_BOOT || ptype == EFI_SYSTEM || (setup && !is_system) {
            continue;
        }
        if is_system {
            next = DiskState::Source;
        } else if next != DiskState::Source {
            next = DiskState::Mounted;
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
                pnp_vt.start_device = Some(partmgr_pdo_start);
                pnp_vt.register_dma_backing = Some(partition_pdo_register_dma_backing);
                child_init.pnp_ops = Some(pnp_vt);
                let geometry = PartitionGeometry::from_lbas(
                    e.first_lba,
                    e.last_lba,
                    NonZeroU32::new(sec_sz_u32)
                        .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?,
                )
                .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
                child_init.set_dev_ext_from(PartDevExt {
                    geometry,
                    parent: Arc::downgrade(&parent_dn),
                    part: PartitionInfo {
                        disk: DiskInfo {
                            read_only: di.read_only || (is_system && read_only_boot),
                            ..*di
                        },
                        gpt_header: Some(hdr),
                        gpt_entry: Some(e),
                    },
                });
                Ok(child_init)
            },
        )
        .await?;
    }
    *state = next;
    Ok(DriverStep::Continue)
}

impl PartitionInfoProtocol for PartDevExt {
    fn query(&self) -> Result<PartitionInfo, KernelError> {
        Ok(self.part.clone())
    }
}

#[lifecycle_handler]
async fn part_remove(_dev: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    Ok(())
}

#[lifecycle_handler]
async fn part_force_remove(
    _dev: &Arc<DeviceObject>,
    _cause: &RemovalCause,
) -> Result<(), KernelError> {
    Ok(())
}
