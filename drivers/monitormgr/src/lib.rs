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
use kernel_api::kernel_types::io::{DeviceControlHandler, DeviceControlOp};
use user_types::object::{DeviceInterfaceId, ObjectRights};
use kernel_api::pnp::{
    DriverStep, PnpOps, RemovalCause, RemovalError, StartDevice, create_control_device_with_init,
};
use kernel_api::protocol::display::{DisplayClassClient, DisplayClassProtocol};
use user_types::device::display::{
    IOCTL_MONITOR_ACQUIRE, IOCTL_MONITOR_CONFIGURE, IOCTL_MONITOR_LIST, MONITOR_ACTIVE,
    MONITOR_CONNECTED, MonitorAcquire, MonitorConfigure, MonitorRecord,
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
                    let record = MonitorRecord {
                        id,
                        flags: u32::from(info.connected) * MONITOR_CONNECTED
                            | u32::from(info.active) * MONITOR_ACTIVE,
                        current: info.current,
                        mode_count: info.modes.len() as u32,
                        path_len: path.len() as u32,
                    };
                    output.extend_from_slice(&record.to_le_bytes());
                    output.extend_from_slice(path.as_bytes());
                    for mode in info.modes {
                        output.extend_from_slice(&mode.to_le_bytes());
                    }
                }
            }
            IOCTL_MONITOR_CONFIGURE | IOCTL_MONITOR_ACQUIRE => {
                let invalid = || error(DriverErrorKind::InvalidParameter);
                let (id, configuration) = if req.code == IOCTL_MONITOR_CONFIGURE {
                    let config = MonitorConfigure::from_le_bytes(input.try_into().map_err(|_| invalid())?);
                    if config.active > 1 {
                        return Err(invalid());
                    }
                    (config.id, Some(config))
                } else {
                    let acquire = MonitorAcquire::from_le_bytes(input.try_into().map_err(|_| invalid())?);
                    (acquire.id, None)
                };
                let device = OUTPUTS
                    .lock()
                    .values()
                    .find(|(key, _)| *key == id)
                    .and_then(|(_, weak)| weak.upgrade())
                    .ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;
                let display = DisplayClassClient::open_lower(&device).map_err(error)?;
                if let Some(config) = configuration {
                    display.configure(config.mode, config.active == 1)?;
                } else {
                    req.memory_export = Some(display.acquire()?);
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
    init
        .publish_interface(
            DeviceInterfaceId::MonitorManager,
            &[
                (IOCTL_MONITOR_LIST, ObjectRights::OBSERVE),
                (IOCTL_MONITOR_CONFIGURE, ObjectRights::CONFIGURE),
                (IOCTL_MONITOR_ACQUIRE, ObjectRights::ACQUIRE_MEMORY),
            ],
        )
        .map_err(error)?;
    create_control_device_with_init(driver, env!("CARGO_PKG_NAME").into(), init)?;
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
