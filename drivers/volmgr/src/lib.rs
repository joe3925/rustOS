#![no_std]
#![no_main]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]
#![feature(likely_unlikely)]
#![allow(async_fn_in_trait)]

use kernel_api::lifecycle_handler;
use kernel_api::pnp::{RemovalCause, RemovalError};
use crate::cache_core::core::VolumeCache;
use crate::cache_traits::{CacheConfig, CacheError, VolumeCacheBackend};
use alloc::sync::{Arc, Weak};
use alloc::{format, vec};
use core::cmp::min;
use core::future::Future;
use core::hint::{cold_path, unlikely};
use core::panic::PanicInfo;
use core::slice;
use kernel_api::device::{
    DeviceInit, DeviceObject, DriverObject, open_public_protocol, publish_stack_protocol,
    register_protocol,
};
use kernel_api::error::{
    DriverErrorKind, KernelError, ResultErrorContext, error, error_with_message,
};
use kernel_api::kernel_types::dma::{FromDevice, IoBuffer, IoBufferBacking};
use kernel_api::kernel_types::guid_to_string;
use kernel_api::kernel_types::io::{
    DeviceFlush, DeviceFlushDirty, DeviceFlushDirtyOp, DeviceFlushOp, DeviceFlushOwner,
    DeviceFlushOwnerOp, DeviceRead, DeviceReadOp, DeviceWrite, DeviceWriteOp, IoTarget,
    PartitionInfo,
};
use kernel_api::kernel_types::pnp::DeviceIds;
use kernel_api::kernel_types::protocol::disk::PartitionInfoProtocol;
use kernel_api::kernel_types::protocol::volmgr::{VolumeProtocol, VolumeProtocolVTable};
use kernel_api::pnp::io::send_down_stack;
use kernel_api::pnp::{
    DriverStep, InitComplete, PnpOp, PnpOps, QueryDeviceRelations, RegisterDmaBacking,
    StartDevice, pnp,
    create_child_with_init, get_device_target,
};
use kernel_api::request::{Flush, FlushDirty, FlushOwner, Read, Write};
#[cfg(not(test))]
use kernel_api::util::panic_common;
use kernel_api::{println, request_handler};
use kernel_sync::locks::AsyncMutex;
use spin::Once;

extern crate alloc;
use core::num::NonZeroU32;
use kernel_api::kernel_types::storage::{BIOS_BOOT, EFI_SYSTEM, PartitionGeometry};
mod cache;
mod cache_core;
mod cache_traits;
static MOD_NAME: &str = option_env!("CARGO_PKG_NAME").unwrap_or(module_path!());

const BLOCK_SIZE: usize = 1024 * 64;
const CACHE_CAPACITY_BYTES: usize = 1024 * 1024 * 50;

struct VolPdoIo;

impl DeviceRead for VolPdoIo {
    #[request_handler]
    async fn handler<'req, 'data, 'b>(
        dev: &Arc<DeviceObject>,
        req: &'b mut [Read<'data>],
    ) -> Result<DriverStep, KernelError> {
        let dx = ext::<VolPdoExt>(dev);

        let vol_len = dx.len_bytes;

        for read in req.iter_mut() {
            read.len = volume_request_len(
                vol_len,
                read.offset,
                read.len,
                read.no_buffer,
                read.buffer.as_ref().map_or(0, |buffer| buffer.len()),
                "read",
            )?
            .unwrap_or(0);
        }

        let cache = &dx.cache;

        match cache.read_request(req).await {
            Ok(()) => Ok(DriverStep::Complete),
            Err(err) => {
                cold_path();
                Err(cache_error("servicing a cached volume read", err))
            }
        }
    }
}

impl DeviceWrite for VolPdoIo {
    #[request_handler]
    async fn handler<'req, 'data, 'b>(
        dev: &Arc<DeviceObject>,
        req: &'b mut [Write<'data>],
    ) -> Result<DriverStep, KernelError> {
        let dx = ext::<VolPdoExt>(dev);

        let vol_len = dx.len_bytes;

        for write in req.iter_mut() {
            write.len = volume_request_len(
                vol_len,
                write.offset,
                write.len,
                write.no_buffer,
                write.buffer.as_ref().map_or(0, |buffer| buffer.len()),
                "write",
            )?
            .unwrap_or(0);
        }

        let cache = &dx.cache;

        match cache.write_request(req).await {
            Ok(()) => Ok(DriverStep::Complete),
            Err(err) => {
                cold_path();
                Err(cache_error("servicing a cached volume write", err))
            }
        }
    }
}

impl DeviceFlush for VolPdoIo {
    #[request_handler]
    async fn handler<'req, 'b>(
        dev: &Arc<DeviceObject>,
        req: &'b mut Flush,
    ) -> Result<DriverStep, KernelError> {
        vol_pdo_flush_common(dev, req.should_block, None).await
    }
}

impl DeviceFlushDirty for VolPdoIo {
    #[request_handler]
    async fn handler<'req, 'b>(
        dev: &Arc<DeviceObject>,
        req: &'b mut FlushDirty,
    ) -> Result<DriverStep, KernelError> {
        vol_pdo_flush_common(dev, req.should_block, None).await
    }
}

impl DeviceFlushOwner for VolPdoIo {
    #[request_handler]
    async fn handler<'req, 'b>(
        dev: &Arc<DeviceObject>,
        req: &'b mut FlushOwner,
    ) -> Result<DriverStep, KernelError> {
        let body = req;
        vol_pdo_flush_common(dev, body.should_block, Some(body.owner)).await
    }
}

struct CacheBackend {
    owner: Weak<DeviceObject>,
    target: IoTarget,
    /// Total addressable bytes for the volume (computed from partition info).
    volume_bytes: u64,
}

impl CacheBackend {
    fn new(owner: &Arc<DeviceObject>, target: IoTarget, volume_bytes: u64) -> Self {
        Self {
            owner: Arc::downgrade(owner),
            target,
            volume_bytes,
        }
    }

    #[inline]
    fn block_len(&self, lba: u64) -> Option<usize> {
        let start = lba.checked_mul(BLOCK_SIZE as u64)?;
        if unlikely(start >= self.volume_bytes) {
            cold_path();
            return None;
        }
        let remaining = self.volume_bytes - start;
        Some(min(remaining, BLOCK_SIZE as u64) as usize)
    }

    #[inline]
    fn request_len_from_offset(&self, offset: u64, len: usize) -> Option<usize> {
        if offset >= self.volume_bytes {
            cold_path();
            return None;
        }
        let remaining = self.volume_bytes - offset;
        Some(min(len as u64, remaining) as usize)
    }
}

impl VolumeCacheBackend for CacheBackend {
    fn task_owner(&self) -> Option<Arc<DeviceObject>> { self.owner.upgrade() }

    type Error = KernelError;

    fn volume_len(&self) -> u64 {
        self.volume_bytes
    }

    async fn read_phys_framed<'a, 'buffer>(
        &'a self,
        lba: u64,
        blocks: usize,
        buffer: IoBuffer<'buffer, 'buffer, FromDevice>,
    ) -> Result<usize, Self::Error> {
        if unlikely(blocks == 0) {
            cold_path();
            return Ok(0);
        }

        let Some(offset) = lba.checked_mul(BLOCK_SIZE as u64) else {
            cold_path();
            return Err(error(DriverErrorKind::InvalidParameter)).with_context(|| {
                format!("calculating volmgr cache read offset for LBA {lba}, block count {blocks}")
            });
        };

        let mut total_len = 0usize;
        let mut block_idx = 0usize;
        while block_idx < blocks {
            let Some(block_lba) = lba.checked_add(block_idx as u64) else {
                cold_path();
                return Err(error(DriverErrorKind::InvalidParameter)).with_context(|| {
                    format!(
                        "calculating volmgr cache block LBA from base {lba} and index {block_idx}"
                    )
                });
            };
            let block_len = match self.block_len(block_lba) {
                Some(block_len) => block_len,
                None => {
                    cold_path();
                    println!(
                        "volmgr: CacheBackend::read_phys_framed invalid lba {} for volume length {}",
                        block_lba, self.volume_bytes
                    );
                    return Err(error(DriverErrorKind::InvalidParameter)).with_context(|| {
                        format!(
                            "reading cache block LBA {block_lba} beyond volume length {}",
                            self.volume_bytes
                        )
                    });
                }
            };
            let Some(next_total_len) = total_len.checked_add(block_len) else {
                cold_path();
                return Err(error(DriverErrorKind::InvalidParameter)).with_context(|| {
                    format!("accumulating cache read length at block index {block_idx}")
                });
            };
            total_len = next_total_len;
            block_idx += 1;
        }

        if unlikely(buffer.len() < total_len) {
            cold_path();
            return Err(error(DriverErrorKind::InvalidParameter)).with_context(|| {
                format!(
                    "cache read buffer has {} bytes but {total_len} are required for LBA {lba}, block count {blocks}",
                    buffer.len()
                )
            });
        }

        let mut req = Read::new(offset, total_len, false, Some(buffer));
        send_down_stack(&self.target, slice::from_mut(&mut req))
            .await
            .map(|_| ())
            .with_context(|| {
                format!(
                    "reading lower volume at cache LBA {lba}, block count {blocks}, byte length {total_len}"
                )
            })?;

        if req.len != total_len {
            return Err(error(DriverErrorKind::DeviceError)
                .with_context("incomplete lower-volume cache read"));
        }
        Ok(total_len)
    }
    fn read_request<'data>(
        &self,
        req: &mut [Read<'data>],
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async move {
            let (first_offset, first_len) = {
                let r = &mut *req;
                let mut first_offset = 0u64;
                let mut first_len = 0usize;
                let mut first = true;
                for body in &mut r.iter_mut() {
                    let offset = body.offset;
                    let len = body.len;

                    let max_len = match self.request_len_from_offset(offset, len) {
                        Some(max_len) => max_len,
                        None => {
                            cold_path();
                            println!(
                                "volmgr: CacheBackend::read_request invalid read offset {} len {} for volume length {}",
                                offset, len, self.volume_bytes
                            );
                            return Err(error(DriverErrorKind::InvalidParameter)).with_context(
                                    || {
                                        format!(
                                            "reading volume at offset {offset} with length {len} beyond volume length {}",
                                            self.volume_bytes
                                        )
                                    },
                                );
                        }
                    };

                    if unlikely(max_len == 0 || max_len != len) {
                        cold_path();
                        println!(
                            "volmgr: CacheBackend::read_request read exceeds volume offset {} len {} max_len {} volume length {}",
                            offset, len, max_len, self.volume_bytes
                        );
                        return Err(error(DriverErrorKind::InvalidParameter)).with_context(|| {
                                format!(
                                    "volume read at offset {offset} with length {len} exceeds remaining length {max_len}"
                                )
                            });
                    }

                    if !body.no_buffer {
                        let buffer = body
                                .buffer
                                .as_mut()
                                .ok_or_else(|| error(DriverErrorKind::InvalidParameter))
                                .with_context(|| {
                                    format!(
                                        "volume read at offset {offset} with length {len} is missing its buffer"
                                    )
                                })?;

                        buffer
                                .ensure_phys_described()
                                .map_err(|_| error(DriverErrorKind::InsufficientResources))
                                .with_context(|| {
                                    format!(
                                        "describing the physical buffer for volume read at offset {offset} with length {len}"
                                    )
                                })?;
                    }

                    if first {
                        first_offset = offset;
                        first_len = len;
                        first = false;
                    }
                }

                (first_offset, first_len)
            };

            send_down_stack(&self.target, req)
                .await
                .map(|_| ())
                .with_context(|| {
                    format!(
                        "forwarding volume read batch beginning at offset {first_offset}, length {first_len}"
                    )
                })?;

            Ok(())
        }
    }
    fn write_request<'data>(
        &self,
        req: &mut [Write<'data>],
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async move {
            let (first_offset, first_len) = {
                let w = &mut *req;
                let mut first_offset = 0u64;
                let mut first_len = 0usize;
                let mut first = true;

                for body in w.iter_mut() {
                    let offset = body.offset;
                    let len = body.len;

                    let max_len = match self.request_len_from_offset(offset, len) {
                        Some(max_len) => max_len,
                        None => {
                            cold_path();
                            println!(
                                "volmgr: CacheBackend::write_request invalid write offset {} len {} for volume length {}",
                                offset, len, self.volume_bytes
                            );
                            return Err(error(DriverErrorKind::InvalidParameter)).with_context(
                                || {
                                    format!(
                                        "writing volume at offset {offset} with length {len} beyond volume length {}",
                                        self.volume_bytes
                                    )
                                },
                            );
                        }
                    };

                    if unlikely(max_len == 0 || max_len != len) {
                        cold_path();
                        println!(
                            "volmgr: CacheBackend::write_request write exceeds volume offset {} len {} max_len {} volume length {}",
                            offset, len, max_len, self.volume_bytes
                        );
                        return Err(error(DriverErrorKind::InvalidParameter)).with_context(|| {
                            format!(
                                "volume write at offset {offset} with length {len} exceeds remaining length {max_len}"
                            )
                        });
                    }

                    if !body.no_buffer {
                        let buffer = body
                            .buffer
                            .as_mut()
                            .ok_or_else(|| error(DriverErrorKind::InvalidParameter))
                            .with_context(|| {
                                format!(
                                    "volume write at offset {offset} with length {len} is missing its buffer"
                                )
                            })?;

                        buffer
                            .ensure_phys_described()
                            .map_err(|_| error(DriverErrorKind::InsufficientResources))
                            .with_context(|| {
                                format!(
                                    "describing the physical buffer for volume write at offset {offset} with length {len}"
                                )
                            })?;
                    }

                    if first {
                        first_offset = offset;
                        first_len = max_len;
                        first = false;
                    }
                }

                (first_offset, first_len)
            };

            send_down_stack(&self.target, req)
                .await
                .map(|_| ())
                .with_context(|| {
                    format!(
                        "forwarding volume write batch beginning at offset {first_offset}, length {first_len}"
                    )
                })?;

            Ok(())
        }
    }

    async fn flush_device<'a>(&'a self) -> Result<(), Self::Error> {
        let mut req = Flush { should_block: true };
        send_down_stack(&self.target, &mut req)
            .await
            .map(|_| ())
            .with_context(|| "flushing the lower device for the volume cache")
    }
    fn dma_map_cache(
        &self,
        backing: &IoBufferBacking<'_>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async move {
            let mut req = RegisterDmaBacking { backing };

            pnp::send_down_stack(&self.target, &mut req)
                .await
                .map(|_| ())
                .with_context(|| "registering volume-cache DMA backing with the lower device")?;

            Ok(())
        }
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}

#[repr(C)]
struct VolExt {
    part: Once<PartitionInfo>,
    enumerated: AsyncMutex<bool>,
}

impl Default for VolExt {
    fn default() -> Self {
        Self {
            part: Once::new(),
            enumerated: AsyncMutex::new(false),
        }
    }
}

#[inline]
pub fn ext<'a, T: 'static>(dev: &'a Arc<DeviceObject>) -> &'a T {
    dev.try_devext().expect("Failed to get volmgr dev ext")
}

type VolCache = VolumeCache<CacheBackend, BLOCK_SIZE>;

#[repr(C)]
struct VolPdoExt {
    part: PartitionInfo,
    cache: Arc<VolCache>,
    len_bytes: u64,
}

#[inline]
fn partition_len_bytes(pi: &PartitionInfo) -> Option<u64> {
    let entry = pi.gpt_entry?;
    PartitionGeometry::from_lbas(
        entry.first_lba,
        entry.last_lba,
        NonZeroU32::new(pi.disk.logical_block_size)?,
    )
    .map(PartitionGeometry::len_bytes)
}

#[inline]
fn cache_error(context: &str, err: CacheError<KernelError>) -> KernelError {
    match err {
        CacheError::Backend(err) => err.with_context(context),
        CacheError::InvalidConfig => error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!("{context}: invalid cache configuration"),
        ),
        CacheError::OffsetOverflow => error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!("{context}: cache offset overflow"),
        ),
        CacheError::IncompleteTransfer => error_with_message(
            DriverErrorKind::DeviceError,
            format_args!("{context}: incomplete lower-volume transfer"),
        ),
        CacheError::Closed => error_with_message(
            DriverErrorKind::DeviceNotReady,
            format_args!("{context}: volume cache is closed"),
        ),
        CacheError::NoFreePages => error_with_message(
            DriverErrorKind::InsufficientResources,
            format_args!("{context}: volume cache has no free pages"),
        ),
        CacheError::InsufficientResources => error_with_message(
            DriverErrorKind::InsufficientResources,
            format_args!("{context}: insufficient cache resources"),
        ),
        CacheError::InvalidIoBuffer(buffer_error) => error_with_message(
            DriverErrorKind::InvalidParameter,
            format_args!("{context}: invalid cache I/O buffer: {buffer_error:?}"),
        ),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    driver.set_device_add(vol_device_add);
    Ok(())
}

pub extern "C" fn vol_device_add(
    _driver: &Arc<DriverObject>,
    dev_init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    let mut pnp_ops = PnpOps::new();
    pnp_ops.init_complete.set(vol_init_complete);
    pnp_ops.remove = Some(vol_remove);
    pnp_ops.force_remove = Some(vol_force_remove);
    pnp_ops.query_device_relations.set(vol_enumerate_devices);

    dev_init.set_dev_ext_default::<VolExt>();
    dev_init.pnp_ops = Some(pnp_ops);
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn vol_init_complete<'req, 'data, 'b>(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &'b mut InitComplete,
) -> Result<DriverStep, KernelError> {
    let devnode = dev.devnode().unwrap();
    let proto = match open_public_protocol::<PartitionInfoProtocol>(dev, &devnode) {
        Ok(p) => p,
        Err(e) => {
            cold_path();
            return Err(error(e))
                .with_context(|| "opening the public partition-info protocol in volmgr");
        }
    };
    let pi = match proto.query() {
        Ok(pi) => pi,
        Err(e) => {
            cold_path();
            return Err(e).with_context(|| "querying partition information in volmgr");
        }
    };

    let dx = ext::<VolExt>(&dev);
    dx.part.call_once(|| pi);

    Ok(DriverStep::Continue)
}

#[request_handler]
pub async fn vol_enumerate_devices<'a, 'b>(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &'b mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    let dx = ext::<VolExt>(&device);

    let Some(pi) = dx.part.get() else {
        return Ok(DriverStep::Continue);
    };
    let (Some(_), Some(ent)) = (pi.gpt_header, pi.gpt_entry) else {
        return Ok(DriverStep::Continue);
    };

    let mut enumerated = dx.enumerated.lock().await;
    if *enumerated {
        return Ok(DriverStep::Continue);
    }

    let parent_dn = if let Some(dn) = device.devnode() {
        dn
    } else {
        return Err(error(DriverErrorKind::NoSuchDevice))
            .with_context(|| "enumerating a volume whose parent device node was removed");
    };

    let zero = [0u8; 16];
    const MICROSOFT_RESERVED: [u8; 16] = [
        0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D, 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15,
        0xAE,
    ];

    let ptype = ent.partition_type_guid;
    if ptype == zero || ptype == EFI_SYSTEM || ptype == BIOS_BOOT || ptype == MICROSOFT_RESERVED {
        return Ok(DriverStep::Continue);
    }

    let part_guid_s = guid_to_string(&ent.unique_partition_guid);
    let name = format!("Volume{}", &part_guid_s[..8]);
    let inst = format!("STOR\\VOLUME\\{}\\0000", part_guid_s);

    let ids = DeviceIds {
        hardware: vec!["STOR\\Volume".into(), "STOR\\Volume\\GPT".into()],
        compatible: vec!["STOR\\Volume".into()],
    };

    create_child_with_init(
        device,
        name,
        inst,
        ids,
        Some("Volume".into()),
        async {
            let mut pnp_ops = PnpOps::new();
            pnp_ops.start_device.set(vol_pdo_start);
            pnp_ops.remove = Some(vol_pdo_remove_device);
            pnp_ops.force_remove = Some(vol_force_remove);
            pnp_ops
                .register_dma_backing
                .set(vol_pdo_register_dma_backing);

            let mut init = DeviceInit::with_pnp(Some(pnp_ops));
            init.ops.register::<DeviceReadOp, VolPdoIo>();
            init.ops.register::<DeviceWriteOp, VolPdoIo>();
            init.ops.register::<DeviceFlushOp, VolPdoIo>();
            init.ops.register::<DeviceFlushDirtyOp, VolPdoIo>();
            init.ops.register::<DeviceFlushOwnerOp, VolPdoIo>();
            let tgt = get_device_target(&parent_dn.instance_path).ok_or_else(|| {
                error(DriverErrorKind::NoSuchDevice).with_context(format!(
                    "resolving the lower I/O target for volume parent {}",
                    parent_dn.instance_path
                ))
            })?;
            let part_info = dx.part.get().unwrap().clone();
            let vol_len = partition_len_bytes(&part_info).ok_or_else(|| {
                error(DriverErrorKind::InvalidParameter)
                    .with_context("calculating volume length from GPT partition information")
            })?;

            let backend = Arc::new(CacheBackend::new(device, tgt, vol_len));
            let cfg = CacheConfig::new(CACHE_CAPACITY_BYTES / BLOCK_SIZE, 50, 25);
            let cache = VolCache::new(backend, cfg)
                .await
                .map_err(|err| cache_error("initializing the volume cache", err))?;
            init.set_dev_ext_from(VolPdoExt {
                part: part_info,
                cache: Arc::new(cache),
                len_bytes: vol_len,
            });
            Ok(init)
        },
    ).await?;
    *enumerated = true;

    Ok(DriverStep::Continue)
}

fn volume_request_len(
    volume_len: u64,
    offset: u64,
    requested: usize,
    no_buffer: bool,
    buffer_len: usize,
    operation: &str,
) -> Result<Option<usize>, KernelError> {
    if unlikely(requested == 0) {
        cold_path();
        return Ok(None);
    }
    if unlikely(offset >= volume_len) {
        cold_path();
        return Err(error(DriverErrorKind::InvalidParameter)).with_context(|| {
            format!("volume {operation} offset {offset} is outside volume length {volume_len}")
        });
    }
    if unlikely(
        offset
            .checked_add(requested as u64)
            .map_or(true, |end| end > volume_len),
    ) {
        cold_path();
        return Err(error(DriverErrorKind::InvalidParameter)).with_context(|| {
            format!(
                "volume {operation} range offset {offset}, length {requested} exceeds volume length {volume_len}"
            )
        });
    }
    let len = if no_buffer {
        requested
    } else {
        min(requested, buffer_len)
    };
    Ok((len != 0).then_some(len))
}

async fn vol_pdo_flush_common(
    dev: &Arc<DeviceObject>,
    should_block: bool,
    flush_owner: Option<u64>,
) -> Result<DriverStep, KernelError> {
    let cache = &ext::<VolPdoExt>(dev).cache;
    let result = if should_block {
        cache.flush(flush_owner).await
    } else {
        cache.flush_background(flush_owner)
    };
    result
        .map(|()| DriverStep::Complete)
        .map_err(|err| match flush_owner {
            Some(owner) => cache_error(&format!("flushing volume-cache owner {owner}"), err),
            None => cache_error("flushing the volume cache", err),
        })
}

#[request_handler]
async fn vol_pdo_start<'req, 'data, 'b>(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &'b mut StartDevice,
) -> Result<DriverStep, KernelError> {
    if let Some(dn) = dev.devnode() {
        register_protocol::<VolumeProtocol>(dev, &VOLMGR_INFO_VTABLE)
            .map_err(error)
            .with_context(|| "registering the volmgr volume protocol")?;
        publish_stack_protocol::<VolumeProtocol>(&dn)
            .map_err(error)
            .with_context(|| "publishing the volmgr volume protocol")?;
    }
    Ok(DriverStep::Continue)
}

#[lifecycle_handler]
pub async fn vol_pdo_remove_device(dev: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    let dx = ext::<VolPdoExt>(dev);
    dx.cache.close(true).await.map_err(|err| {
        RemovalError::Incomplete(cache_error("closing and flushing the volume cache during device removal", err))
    })?;
    Ok(())
}

#[lifecycle_handler]
async fn vol_remove(_dev: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    Ok(())
}

#[lifecycle_handler]
async fn vol_force_remove(dev: &Arc<DeviceObject>, _cause: &RemovalCause) -> Result<(), KernelError> {
    if let Ok(extension) = dev.try_devext::<VolPdoExt>() {
        extension.cache.close(false).await.map_err(|err| cache_error("draining a removed volume", err))?;
    }
    Ok(())
}

#[request_handler]
async fn vol_pdo_register_dma_backing<'req, 'data, 'b>(
    _pdo: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &'b mut RegisterDmaBacking<'data>,
) -> Result<DriverStep, KernelError> {
    Ok(DriverStep::Complete)
}

extern "C" fn vol_partition_info(device: &Arc<DeviceObject>) -> Result<PartitionInfo, KernelError> {
    let dx = ext::<VolPdoExt>(device);
    Ok(dx.part.clone())
}
const VOLMGR_INFO_VTABLE: VolumeProtocolVTable = VolumeProtocolVTable::new(vol_partition_info);
