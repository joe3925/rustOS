#![no_std]
#![no_main]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]
#![feature(likely_unlikely)]
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use alloc::{format, vec};
use core::hint::cold_path;
use core::mem::size_of;
#[cfg(not(test))]
use core::panic::PanicInfo;
use core::ptr::read_unaligned;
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
    DeviceWrite, DeviceWriteOp, DiskInfo, GptHeader, GptPartitionEntry, PartitionInfo,
};
use kernel_api::kernel_types::pnp::DeviceIds;
use kernel_api::kernel_types::protocol::disk::{
    DiskInfoProtocol, DiskInfoProtocolVTable, PartitionInfoProtocol, PartitionInfoProtocolVTable,
};
use kernel_api::kernel_types::request::IoctlData;
use kernel_api::pnp::io::{send_next_lower, send_to_stack_top};
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, InitComplete, PnpOp, PnpOps, QueryDeviceRelations,
    RegisterDmaBacking, StartDevice, driver_set_evt_device_add, pnp,
    pnp_create_child_devnode_and_pdo_with_init,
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
    driver_set_evt_device_add(driver, partmgr_device_add);
    Ok(())
}

pub extern "C" fn partmgr_device_add(
    _driver: &Arc<DriverObject>,
    init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    init.set_dev_ext_default::<PartMgrExt>();

    let mut pnp = PnpOps::new();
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
    base_bytes: u64,
    len_bytes: u64,
    block_size: u32,
    part: PartitionInfo,
    parent: Weak<DevNode>,
}

struct PartitionPdoIo;

fn partition_geometry(dx: &PartDevExt) -> (u64, u64, u64) {
    (dx.len_bytes, dx.base_bytes, u64::from(dx.block_size))
}

fn validate_partition_chain(
    requests: impl Iterator<Item = (u64, usize, bool, Option<usize>)>,
    part_bytes: u64,
    block_size: u64,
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
        let end = offset
            .checked_add(len as u64)
            .ok_or(DriverErrorKind::InvalidParameter)?;
        if end > part_bytes {
            return Err(DriverErrorKind::InvalidParameter);
        }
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
        request: &'b mut Read<'data>,
    ) -> Result<DriverStep, KernelError> {
        let dx = ext::<PartDevExt>(&device);
        let (part_bytes, base, block_size) = partition_geometry(&dx);

        {
            let body = &request;
            if let Err(kind) = validate_partition_chain(
                body.iter().map(|read| {
                    (
                        read.offset,
                        read.len,
                        read.no_buffer,
                        read.buffer.as_ref().map(|buffer| buffer.len()),
                    )
                }),
                part_bytes,
                block_size,
            ) {
                cold_path();
                return Err(error(kind));
            }
        }

        for read in request.iter_mut() {
            read.offset = read
                .offset
                .checked_add(base)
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
        request: &'b mut Write<'data>,
    ) -> Result<DriverStep, KernelError> {
        let dx = ext::<PartDevExt>(&device);
        let (part_bytes, base, block_size) = partition_geometry(&dx);

        {
            let body = &request;
            if let Err(kind) = validate_partition_chain(
                body.iter().map(|write| {
                    (
                        write.offset,
                        write.len,
                        write.no_buffer,
                        write.buffer.as_ref().map(|buffer| buffer.len()),
                    )
                }),
                part_bytes,
                block_size,
            ) {
                cold_path();
                return Err(error(kind));
            }
        }

        for write in request.iter_mut() {
            write.offset = write
                .offset
                .checked_add(base)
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
        .dev_node
        .get()
        .and_then(|node| node.upgrade())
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

    let devnode = dev.dev_node.get().unwrap().upgrade().unwrap();
    let proto = match open_public_protocol::<DiskInfoProtocol>(&devnode) {
        Ok(p) => p,
        Err(kind) => {
            cold_path();
            return Err(error(kind).with_context("opening the disk information protocol"));
        }
    };

    let di = match (proto.query)(&proto.provider()) {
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
    let result = send_next_lower(dev.clone(), &mut child_req)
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

    if hdr_bytes.len() < size_of::<GptHeader>() {
        return Ok(DriverStep::Continue);
    }

    let hdr: GptHeader = unsafe { read_unaligned(hdr_bytes.as_ptr() as *const GptHeader) };

    if &hdr.signature != b"EFI PART" {
        *enumerated = true;
        return Ok(DriverStep::Continue);
    }
    if hdr.partition_entry_size != 128 || hdr.num_partition_entries == 0 {
        return Ok(DriverStep::Continue);
    }

    let total_bytes = (hdr.num_partition_entries as usize)
        .checked_mul(hdr.partition_entry_size as usize)
        .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
    let aligned_bytes = total_bytes
        .checked_next_multiple_of(sec_sz)
        .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
    let table_offset = hdr
        .partition_entry_lba
        .checked_mul(sec_sz as u64)
        .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
    let disk_bytes = di
        .total_logical_blocks
        .checked_mul(sec_sz as u64)
        .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
    if table_offset
        .checked_add(aligned_bytes as u64)
        .is_none_or(|end| end > disk_bytes)
        || hdr.first_usable_lba > hdr.last_usable_lba
        || hdr.last_usable_lba >= di.total_logical_blocks
    {
        return Err(error(DriverErrorKind::InvalidParameter));
    }
    let entries = read_from_lower_async(&device, table_offset, aligned_bytes).await?;

    let parent_dn = match device.dev_node.get().unwrap().upgrade() {
        Some(dn) => dn,
        None => {
            return Err(error(DriverErrorKind::DeviceNotReady));
        }
    };

    let disk_guid_s = guid_to_string(&hdr.disk_guid);

    let mut idx: u32 = 0;
    for ch in entries[..total_bytes].chunks_exact(128) {
        let e: GptPartitionEntry =
            unsafe { read_unaligned(ch.as_ptr() as *const GptPartitionEntry) };

        if e.partition_type_guid == [0u8; 16] {
            continue;
        }
        idx += 1;

        if e.first_lba < hdr.first_usable_lba
            || e.last_lba > hdr.last_usable_lba
            || e.first_lba > e.last_lba
        {
            continue;
        }

        const EFI_SYSTEM: [u8; 16] = [
            0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
            0xC9, 0x3B,
        ];
        const BIOS_BOOT: [u8; 16] = [
            0x48, 0x61, 0x68, 0x21, 0x49, 0x64, 0x6F, 0x6E, 0x74, 0x4E, 0x65, 0x66, 0x64, 0x45,
            0x46, 0x49,
        ];
        let ptype = e.partition_type_guid;
        if ptype == EFI_SYSTEM || ptype == BIOS_BOOT {
            continue;
        }

        let mut child_init = DeviceInit::new();
        child_init.ops.register::<DeviceReadOp, PartitionPdoIo>();
        child_init.ops.register::<DeviceWriteOp, PartitionPdoIo>();
        child_init.ops.register::<DeviceFlushOp, PartitionPdoIo>();
        child_init
            .ops
            .register::<DeviceFlushDirtyOp, PartitionPdoIo>();

        let mut pnp_vt = PnpOps::new();
        pnp_vt.start_device.set(partmgr_pdo_start);
        pnp_vt
            .register_dma_backing
            .set(partition_pdo_register_dma_backing);
        child_init.pnp_ops = Some(pnp_vt);
        let base_bytes = e.first_lba.checked_mul(sec_sz as u64);
        let len_bytes = e
            .last_lba
            .checked_sub(e.first_lba)
            .and_then(|count| count.checked_add(1))
            .and_then(|count| count.checked_mul(sec_sz as u64));
        let (Some(base_bytes), Some(len_bytes)) = (base_bytes, len_bytes) else {
            continue;
        };
        child_init.set_dev_ext_from(PartDevExt {
            base_bytes,
            len_bytes,
            block_size: sec_sz_u32,
            parent: Arc::downgrade(&parent_dn),
            part: PartitionInfo {
                disk: *di,
                gpt_header: Some(hdr),
                gpt_entry: Some(e),
            },
        });

        let name = format!("Partition{}", idx);
        let inst = format!("STOR\\PARTITION\\{}\\{:04}", disk_guid_s, idx);
        let ids = DeviceIds {
            hardware: vec!["STOR\\Partition".into(), "STOR\\Partition\\GPT".into()],
            compatible: vec!["STOR\\Partition".into()],
        };

        pnp_create_child_devnode_and_pdo_with_init(
            &parent_dn,
            name,
            inst,
            ids,
            Some("DiskPartition".into()),
            child_init,
        );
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
const PARTITION_INFO_VTABLE: PartitionInfoProtocolVTable = PartitionInfoProtocolVTable {
    query: part_partition_info,
};
