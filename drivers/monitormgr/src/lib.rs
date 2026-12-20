#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_api::device::{DeviceInit, DeviceObject, DriverObject, Protocol};
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::kernel_types::device::DeviceAccess;
use kernel_api::kernel_types::io::{DeviceControlHandler, DeviceControlOp};
use kernel_api::pnp::{
    DriverStep, PnpOps, RemovalCause, RemovalError, StartDevice, create_control_device_and_link,
};
use kernel_api::protocol::display::{
    DisplayClassClient, DisplayClassProtocol, IOCTL_MONITOR_ACQUIRE, IOCTL_MONITOR_CONFIGURE,
    IOCTL_MONITOR_LIST, MONITOR_LINK,
};
use kernel_api::request::DeviceControl;
use kernel_api::spin::Mutex;
use kernel_api::util::panic_common;
use kernel_api::{lifecycle_handler, request_handler};

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(env!("CARGO_PKG_NAME"), info)
}

static OUTPUTS: Mutex<BTreeMap<String, (u64, Weak<DeviceObject>)>> = Mutex::new(BTreeMap::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct MonitorControl;

impl DeviceControlHandler for MonitorControl {
    #[request_handler]
    async fn handler(
        _device: &Arc<DeviceObject>,
        req: &mut DeviceControl<'_>,
    ) -> Result<DriverStep, KernelError> {
        let input = req
            .data
            .take_exact::<Vec<u8>>()
            .map_err(|_| error(DriverErrorKind::InvalidParameter))?;
        let mut output = Vec::new();
        match req.code {
            IOCTL_MONITOR_LIST if input.is_empty() => {
                let snapshot = OUTPUTS.lock().clone();
                output.extend_from_slice(&(snapshot.len() as u32).to_le_bytes());
                for (path, (id, weak)) in snapshot {
                    let device = weak
                        .upgrade()
                        .ok_or_else(|| error(DriverErrorKind::DeviceRemoving))?;
                    let info = DisplayClassClient::open_lower(&device)
                        .map_err(error)?
                        .snapshot()?;
                    output.extend_from_slice(&id.to_le_bytes());
                    let flags = u32::from(info.connected) | (u32::from(info.active) << 1);
                    for field in [
                        flags,
                        info.current,
                        info.modes.len() as u32,
                        path.len() as u32,
                    ] {
                        output.extend_from_slice(&field.to_le_bytes());
                    }
                    output.extend_from_slice(path.as_bytes());
                    for mode in info.modes {
                        for field in [
                            mode.width,
                            mode.height,
                            mode.pitch,
                            mode.bytes_per_pixel,
                            mode.format,
                            mode.refresh_millihertz,
                        ] {
                            output.extend_from_slice(&field.to_le_bytes());
                        }
                        output.extend_from_slice(&mode.size.to_le_bytes());
                    }
                }
            }
            IOCTL_MONITOR_CONFIGURE | IOCTL_MONITOR_ACQUIRE if input.len() >= 8 => {
                let id = u64::from_le_bytes(input[..8].try_into().unwrap());
                let device = OUTPUTS
                    .lock()
                    .values()
                    .find(|(key, _)| *key == id)
                    .and_then(|(_, weak)| weak.upgrade())
                    .ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;
                let display = DisplayClassClient::open_lower(&device).map_err(error)?;
                match req.code {
                    IOCTL_MONITOR_CONFIGURE if input.len() == 16 => {
                        let mode = u32::from_le_bytes(input[8..12].try_into().unwrap());
                        let active = u32::from_le_bytes(input[12..].try_into().unwrap());
                        if active > 1 {
                            return Err(error(DriverErrorKind::InvalidParameter));
                        }
                        display.configure(mode, active == 1)?;
                    }
                    IOCTL_MONITOR_ACQUIRE if input.len() == 8 => {
                        req.memory_export = Some(display.acquire()?);
                    }
                    _ => return Err(error(DriverErrorKind::InvalidParameter)),
                }
            }
            _ => return Err(error(DriverErrorKind::InvalidParameter)),
        }
        req.set_data_t(output);
        Ok(DriverStep::Complete)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    let mut init = DeviceInit::with_pnp(Some(PnpOps {
        remove: Some(remove),
        force_remove: Some(force_remove),
        ..PnpOps::new()
    }));
    init.ops.register::<DeviceControlOp, MonitorControl>();
    init.user_ioctls = &[
        (IOCTL_MONITOR_LIST, DeviceAccess::Observe),
        (IOCTL_MONITOR_CONFIGURE, DeviceAccess::Configure),
        (IOCTL_MONITOR_ACQUIRE, DeviceAccess::AcquireMemory),
    ];
    create_control_device_and_link(driver, "monitormgr".into(), init, MONITOR_LINK.into())?;
    driver.set_device_add(add);
    Ok(())
}

extern "C" fn add(
    _driver: &Arc<DriverObject>,
    init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    init.pnp_ops = Some(PnpOps {
        start_device: Some(start),
        remove: Some(remove),
        force_remove: Some(force_remove),
        ..PnpOps::new()
    });
    Ok(DriverStep::Complete)
}

#[request_handler]
async fn start(
    device: &Arc<DeviceObject>,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    let node = device
        .devnode()
        .ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;
    DisplayClassClient::open_lower(device)
        .map_err(error)?
        .snapshot()?;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    OUTPUTS
        .lock()
        .insert(node.instance_path.clone(), (id, Arc::downgrade(device)));
    Ok(DriverStep::Complete)
}

#[lifecycle_handler]
async fn remove(device: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    OUTPUTS
        .lock()
        .retain(|_, (_, weak)| weak.as_ptr() != Arc::as_ptr(device));
    Ok(())
}

#[lifecycle_handler]
async fn force_remove(
    device: &Arc<DeviceObject>,
    _cause: &RemovalCause,
) -> Result<(), KernelError> {
    OUTPUTS
        .lock()
        .retain(|_, (_, weak)| weak.as_ptr() != Arc::as_ptr(device));
    Ok(())
}
