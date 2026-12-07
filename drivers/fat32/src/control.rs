use kernel_api::lifecycle_handler;
use kernel_api::pnp::{RemovalCause, RemovalError};
use crate::block_dev::BlockDev;
use crate::reader_pool::{ReaderPool, ReaderSlot};
use crate::volume::{
    FILE_HANDLE_CAPACITY, FIRST_FILE_OWNER_ID, Fat32Fs, FileHandleTable, METADATA_OWNER_ID,
    MountedFat32, VolCtrlDevExt,
};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::sync::Arc;
use core::num::NonZeroU32;
use core::sync::atomic::AtomicU64;
use fatfs::{Error, FileSystem, FsOptions, IoKind, Read};
use kernel_api::device::{
    DeviceInit, DeviceObject, DriverObject, ProtocolHandle, open_protocol_to_next_lower,
    open_public_protocol,
};
use kernel_api::error::{DriverErrorKind, KernelError, ResultErrorContext, error};
use kernel_api::kernel_types::async_ffi::{AbiFuture, FutureExt};
use kernel_api::kernel_types::io::IoTarget;
use kernel_api::kernel_types::pnp::{ProbeContext, ProbeOutcome};
use kernel_api::kernel_types::protocol::volmgr::VolumeProtocol;
use kernel_api::kernel_types::storage::PartitionGeometry;
use kernel_api::pnp::io::send_down_stack;
use kernel_api::pnp::{
    DriverStep, PnpOp, PnpOps, RemoveDevice, StartDevice, };
use kernel_api::request::Flush;
use kernel_api::request_handler;
use kernel_sync::locks::AsyncRwLock;
use portable_atomic::AtomicU128;
use spin::Mutex;

#[inline]
pub fn ext_mut<'a, T: 'static>(dev: &'a Arc<DeviceObject>) -> &'a T {
    dev.try_devext()
        .expect("failed to get FAT32 device extension")
}

fn volume_geometry(protocol: &ProtocolHandle<VolumeProtocol>) -> Result<(u16, u64), KernelError> {
    let info = protocol.partition_info()
        .with_context(|| "querying FAT32 volume partition information")?;
    let entry = info.gpt_entry.ok_or_else(|| {
        error(DriverErrorKind::InvalidParameter)
            .with_context("FAT32 volume partition information has no GPT entry")
    })?;
    let sector_size = u16::try_from(info.disk.logical_block_size)
        .map_err(|_| error(DriverErrorKind::InvalidParameter))
        .with_context(|| {
            format!(
                "FAT32 logical block size {} does not fit in u16",
                info.disk.logical_block_size
            )
        })?;
    let sectors = PartitionGeometry::from_lbas(
        entry.first_lba,
        entry.last_lba,
        NonZeroU32::new(info.disk.logical_block_size)
            .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?,
    )
    .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?
    .blocks();
    Ok((sector_size, sectors))
}

extern "C" fn fat32_probe<'a>(
    _driver: &Arc<DriverObject>,
    context: &'a ProbeContext,
) -> AbiFuture<'a, ProbeOutcome> {
    async move {
        let protocol = match open_public_protocol::<VolumeProtocol>(&context.owner, &context.devnode) {
            Ok(protocol) => protocol,
            Err(kind) => {
                return ProbeOutcome::Error(
                    error(kind).with_context("opening the FAT32 probe volume protocol"),
                );
            }
        };
        let (sector_size, sectors) = match volume_geometry(&protocol) {
            Ok(geometry) => geometry,
            Err(err) => return ProbeOutcome::Error(err),
        };
        let mut probe_block = match BlockDev::new(
            context.lower_target.clone(),
            sector_size,
            sectors,
            METADATA_OWNER_ID,
        ) {
            Ok(block) => block,
            Err(err) => return ProbeOutcome::Error(err),
        };
        let mut boot_sector = [0_u8; 512];
        if let Err(probe_error) = probe_block
            .read_exact(&mut boot_sector, IoKind::Metadata)
            .await
        {
            return ProbeOutcome::Error(
                probe_error
                    .0
                    .with_context("reading the FAT32 probe boot sector"),
            );
        }
        let fat32_signature = boot_sector[510..512] == [0x55, 0xaa]
            && boot_sector[17..19] == [0, 0]
            && boot_sector[22..24] == [0, 0]
            && u32::from_le_bytes([
                boot_sector[36],
                boot_sector[37],
                boot_sector[38],
                boot_sector[39],
            ]) != 0;
        if !fat32_signature {
            return ProbeOutcome::NoMatch;
        }
        let block = match BlockDev::new(
            context.lower_target.clone(),
            sector_size,
            sectors,
            METADATA_OWNER_ID,
        ) {
            Ok(block) => block,
            Err(err) => return ProbeOutcome::Error(err),
        };
        match FileSystem::new(
            block,
            FsOptions::new().update_accessed_date(false).strict(false),
        )
        .await
        {
            Ok(_) => ProbeOutcome::Match,
            Err(Error::Io(err)) => {
                ProbeOutcome::Error(err.0.with_context("mounting FAT32 during probe"))
            }
            Err(other) => ProbeOutcome::Error(
                error(DriverErrorKind::DeviceError)
                    .with_context(format!("mounting FAT32 during probe: {other:?}")),
            ),
        }
    }
    .into_abi()
}

pub extern "C" fn fat32_device_add(
    _driver: &Arc<DriverObject>,
    init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    let mut pnp = PnpOps::new();
    pnp.start_device.set(fat32_start);
    pnp.remove = Some(fat32_remove);
    pnp.force_remove = Some(fat32_force_remove);
    init.pnp_ops = Some(pnp);
    init.ops.fs.register::<Fat32Fs>();
    init.set_dev_ext_default::<VolCtrlDevExt>();
    Ok(DriverStep::Complete)
}

#[request_handler]
async fn fat32_start(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    _request: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    let protocol = match open_protocol_to_next_lower::<VolumeProtocol>(device) {
        Ok(protocol) => protocol,
        Err(kind) => {
            return Err(error(kind))
                .with_context(|| "opening the lower volume protocol while starting FAT32");
        }
    };
    let (sector_size, sectors) = volume_geometry(&protocol)?;
    let Some(volume_target) = device.lower() else {
        return Err(error(DriverErrorKind::NoSuchDevice))
            .with_context(|| "starting FAT32 without a lower volume target");
    };
    let volume_target = IoTarget::from(volume_target);

    let block = BlockDev::new(
        volume_target.clone(),
        sector_size,
        sectors,
        METADATA_OWNER_ID,
    )?;
    let filesystem = match FileSystem::new(
        block,
        FsOptions::new().update_accessed_date(false).strict(false),
    )
    .await
    {
        Ok(filesystem) => filesystem,
        Err(Error::Io(err)) => return Err(err.0).with_context(|| "mounting the FAT32 filesystem"),
        Err(other) => {
            return Err(error(DriverErrorKind::DeviceError))
                .with_context(|| format!("mounting the FAT32 filesystem: {other:?}"));
        }
    };

    filesystem.set_dirty_flag(true).await.map_err(|err| err.0)?;

    if !AtomicU128::is_lock_free() {
        return Err(error(DriverErrorKind::NotImplemented))
            .with_context(|| "FAT32 reader pool requires native 128-bit atomics");
    }
    let readers = ReaderPool {
        state: AtomicU128::new(0),
    };
    readers.put(Box::new(ReaderSlot {
        reader: BlockDev::new(
            volume_target.clone(),
            sector_size,
            sectors,
            METADATA_OWNER_ID,
        )?,
        next: 0,
    }));
    let mounted = MountedFat32 {
        fs: Arc::new(filesystem),
        metadata: AsyncRwLock::new(()),
        readers,
        handles: Mutex::new(FileHandleTable::with_capacity(FILE_HANDLE_CAPACITY)),
        volume_target,
        sector_size,
        total_sectors: sectors,
        files: Mutex::new(BTreeMap::new()),
        namespace: AsyncRwLock::new(()),
        next_owner: AtomicU64::new(FIRST_FILE_OWNER_ID),
    };
    if ext_mut::<VolCtrlDevExt>(device).mount(mounted).is_err() {
        return Err(error(DriverErrorKind::InvalidParameter))
            .with_context(|| "mounting FAT32 more than once on the same device");
    }
    Ok(DriverStep::Complete)
}

#[lifecycle_handler]
async fn fat32_remove(device: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    if device.is_started() {
        let vdx = ext_mut::<VolCtrlDevExt>(device);
        if !vdx.handles.lock().is_empty() {
            return Err(RemovalError::Refused(error(DriverErrorKind::DeviceNotReady)));
        }
        vdx.fs.flush_metadata().await.map_err(|_| RemovalError::Incomplete(error(DriverErrorKind::DeviceError)))?;
        let mut request = Flush { should_block: true };
        send_down_stack(vdx.volume_target.clone(), &mut request).await.map_err(RemovalError::Incomplete)?;
    }
    Ok(())
}

#[lifecycle_handler]
async fn fat32_force_remove(_device: &Arc<DeviceObject>, _cause: &RemovalCause) -> Result<(), KernelError> {
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    driver.set_probe_device(fat32_probe);
    driver.set_device_add(fat32_device_add);
    Ok(())
}
