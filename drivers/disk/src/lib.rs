#![no_std]
#![no_main]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]
#![feature(likely_unlikely)]
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::hint::{cold_path, unlikely};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, Ordering};
use kernel_api::device::{
    DeviceInit, DeviceObject, DriverObject, open_protocol_to_next_lower, open_public_protocol,
};
use kernel_api::error::{DriverErrorKind, KernelError, ResultErrorContext, error};
use kernel_api::kernel_types::dma::IoBuffer;
use kernel_api::kernel_types::io::{
    DeviceControlHandler, DeviceControlOp, DeviceFlush, DeviceFlushOp, DeviceRead, DeviceReadOp,
    DeviceWrite, DeviceWriteOp, DiskInfo,
};
use kernel_api::kernel_types::protocol::disk::{DiskInfoProtocol, DiskInfoProtocolVTable};
use kernel_api::kernel_types::request::IoctlData;
use kernel_api::pnp::io::send_next_lower;
use kernel_api::pnp::{
    DriverStep, InitComplete, PnpOp, PnpOps, QueryResources, RemoveDevice, StartDevice,
    driver_set_evt_device_add,
};
use kernel_api::request::{DeviceControl, Flush, Read, Write};
use kernel_api::request_handler;
use kernel_api::util::panic_common;

extern crate alloc;
static MOD_NAME: &str = option_env!("CARGO_PKG_NAME").unwrap_or(module_path!());

#[panic_handler]
#[cfg(not(test))]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}

const IOCTL_DRIVE_IDENTIFY: u32 = 0xB000_0004;

struct DiskIo;
fn validate_disk_chain(
    requests: impl Iterator<Item = (u64, usize, bool, Option<usize>)>,
    block_size: u64,
) -> Result<bool, DriverErrorKind> {
    let mut any = false;

    for (offset, len, no_buffer, buffer_len) in requests {
        if len == 0 {
            continue;
        }
        if no_buffer {
            return Err(DriverErrorKind::InvalidParameter);
        }
        let Some(buffer_len) = buffer_len else {
            return Err(DriverErrorKind::InvalidParameter);
        };
        if buffer_len < len {
            return Err(DriverErrorKind::InsufficientResources);
        }
        let len = len as u64;
        if offset % block_size != 0 || !len.is_multiple_of(block_size) {
            return Err(DriverErrorKind::InvalidParameter);
        }
        offset
            .checked_add(len)
            .ok_or(DriverErrorKind::InvalidParameter)?;
        any = true;
    }
    Ok(any)
}

impl DeviceRead for DiskIo {
    #[request_handler]
    async fn handler<'req, 'data, 'b>(
        dev: &Arc<DeviceObject>,
        req: &'b mut Read<'data>,
    ) -> Result<DriverStep, KernelError> {
        let dx = disk_ext(&dev);

        let bs = dx.block_size.load(Ordering::Acquire) as u64;
        if unlikely(bs == 0) {
            cold_path();
            return Err(error(DriverErrorKind::InvalidParameter));
        }

        let any = {
            let body = &req;

            match validate_disk_chain(
                body.iter().map(|read| {
                    (
                        read.offset,
                        read.len,
                        read.no_buffer,
                        read.buffer.as_ref().map(IoBuffer::len),
                    )
                }),
                bs,
            ) {
                Ok(v) => v,
                Err(kind) => {
                    cold_path();
                    return Err(error(kind));
                }
            }
        };

        if !any {
            return Ok(DriverStep::Complete);
        }

        send_next_lower(dev.clone(), req)
            .await
            .with_context(|| "forwarding disk read to the lower device")
    }
}

impl DeviceWrite for DiskIo {
    #[request_handler]
    async fn handler<'req, 'data, 'b>(
        dev: &Arc<DeviceObject>,
        req: &'b mut Write<'data>,
    ) -> Result<DriverStep, KernelError> {
        let dx = disk_ext(&dev);

        let bs = dx.block_size.load(Ordering::Acquire) as u64;
        if unlikely(bs == 0) {
            cold_path();
            return Err(error(DriverErrorKind::InvalidParameter));
        }

        let any = {
            let body = &req;

            match validate_disk_chain(
                body.iter().map(|write| {
                    (
                        write.offset,
                        write.len,
                        write.no_buffer,
                        write.buffer.as_ref().map(IoBuffer::len),
                    )
                }),
                bs,
            ) {
                Ok(v) => v,
                Err(kind) => {
                    cold_path();
                    return Err(error(kind));
                }
            }
        };

        if !any {
            return Ok(DriverStep::Complete);
        }

        send_next_lower(dev.clone(), req)
            .await
            .with_context(|| "forwarding disk write to the lower device")
    }
}
impl DeviceFlush for DiskIo {
    #[request_handler]
    async fn handler<'req, 'b>(
        _dev: &Arc<DeviceObject>,
        _req: &'b mut Flush,
    ) -> Result<DriverStep, KernelError> {
        send_next_lower(_dev.clone(), _req)
            .await
            .with_context(|| "forwarding disk flush to the lower device")
    }
}

impl DeviceControlHandler for DiskIo {
    #[request_handler]
    async fn handler<'req, 'data, 'b>(
        dev: &Arc<DeviceObject>,
        req: &'b mut DeviceControl<'data>,
    ) -> Result<DriverStep, KernelError> {
        let code = req.code;

        match code {
            IOCTL_DRIVE_IDENTIFY => {
                let devnode = dev.dev_node.get().unwrap().upgrade().unwrap();
                let proto = open_public_protocol::<DiskInfoProtocol>(&devnode)
                    .map_err(error)
                    .with_context(|| "opening the disk information protocol")?;
                let info = (proto.query)(&proto.provider())
                    .with_context(|| "querying disk identification information")?;

                req.set_data_t::<DiskInfo>(info);
                Ok(DriverStep::Complete)
            }
            _ => send_next_lower(dev.clone(), req)
                .await
                .with_context(|| "forwarding an unsupported disk control request"),
        }
    }
}

struct DiskExt {
    block_size: AtomicU32,
}

impl Default for DiskExt {
    fn default() -> Self {
        Self {
            block_size: AtomicU32::new(0),
        }
    }
}

#[request_handler]
async fn disk_pnp_start<'req, 'data, 'b>(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &'b mut StartDevice,
) -> Result<DriverStep, KernelError> {
    dev.dev_node
        .get()
        .and_then(|node| node.upgrade())
        .ok_or_else(|| error(DriverErrorKind::Unsuccessful))?;

    Ok(DriverStep::Continue)
}

#[request_handler]
async fn disk_init_complete<'req, 'data, 'b>(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &'b mut InitComplete,
) -> Result<DriverStep, KernelError> {
    if let Err(st) = query_props_sync(dev) {
        cold_path();
        return Err(st);
    }
    Ok(DriverStep::Continue)
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    driver_set_evt_device_add(driver, disk_device_add);
    Ok(())
}

pub extern "C" fn disk_device_add(
    _driver: &Arc<DriverObject>,
    dev_init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    dev_init.ops.register::<DeviceReadOp, DiskIo>();
    dev_init.ops.register::<DeviceWriteOp, DiskIo>();
    dev_init.ops.register::<DeviceControlOp, DiskIo>();
    dev_init.ops.register::<DeviceFlushOp, DiskIo>();

    let mut pnp_vt = PnpOps::new();
    pnp_vt.start_device.set(disk_pnp_start);
    pnp_vt.init_complete.set(disk_init_complete);
    pnp_vt.remove_device.set(disk_pnp_remove);
    dev_init.pnp_ops = Some(pnp_vt);

    dev_init.set_dev_ext_default::<DiskExt>();
    Ok(DriverStep::Complete)
}

#[request_handler]
async fn disk_pnp_remove<'req, 'data, 'b>(
    _dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &'b mut RemoveDevice,
) -> Result<DriverStep, KernelError> {
    Ok(DriverStep::Continue)
}

#[inline]
fn disk_ext<'a>(dev: &'a Arc<DeviceObject>) -> &'a DiskExt {
    dev.try_devext::<DiskExt>().expect("disk dev ext missing")
}

fn query_props_sync(dev: &Arc<DeviceObject>) -> Result<(), KernelError> {
    let proto = match open_protocol_to_next_lower::<DiskInfoProtocol>(dev) {
        Ok(p) => p,
        Err(kind) => {
            cold_path();
            return Err(error(kind));
        }
    };
    let di = (proto.query)(&proto.provider()).with_context(|| "querying lower-disk properties")?;

    if di.logical_block_size == 0 {
        return Err(error(DriverErrorKind::InvalidParameter));
    }
    disk_ext(dev)
        .block_size
        .store(di.logical_block_size, Ordering::Release);

    Ok(())
}
