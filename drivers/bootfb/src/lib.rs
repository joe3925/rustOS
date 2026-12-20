#![no_std]
#![no_main]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use core::panic::PanicInfo;
use kernel_api::device::{DeviceInit, DeviceObject, DriverObject, Protocol};
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::pnp::{
    DeviceIds, DeviceRelationType, DriverStep, PnpOps, QueryDeviceRelations, RemovalCause,
    RemovalError, StartDevice, create_child_with_init, get_boot_framebuffer,
    release_boot_framebuffer, withdraw_boot_framebuffer,
};
use kernel_api::protocol::display::{
    DISPLAY_CLASS, DisplayClassClient, DisplayClassProtocol, DisplayInfo,
};
use kernel_api::util::panic_common;
use kernel_api::{lifecycle_handler, request_handler};

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(env!("CARGO_PKG_NAME"), info)
}

struct BootOutput;

impl DisplayClassProtocol for BootOutput {
    fn snapshot(&self) -> Result<DisplayInfo, KernelError> {
        let (_, mode) = unsafe { get_boot_framebuffer() }
            .ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;
        Ok(DisplayInfo {
            active: true,
            connected: true,
            current: 0,
            modes: vec![mode],
        })
    }

    fn configure(&self, mode: u32, active: bool) -> Result<(), KernelError> {
        if mode != 0 || !active {
            return Err(error(DriverErrorKind::NotImplemented));
        }
        self.snapshot().map(|_| ())
    }

    fn acquire(&self) -> Result<u64, KernelError> {
        unsafe { release_boot_framebuffer() }.ok_or_else(|| error(DriverErrorKind::DeviceNotReady))
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    driver.set_device_add(add);
    Ok(())
}

extern "C" fn add(
    _driver: &Arc<DriverObject>,
    init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    init.pnp_ops = Some(PnpOps {
        query_device_relations: Some(enumerate),
        remove: Some(remove),
        force_remove: Some(force_remove),
        ..PnpOps::new()
    });
    Ok(DriverStep::Complete)
}

#[request_handler]
async fn enumerate(
    device: &Arc<DeviceObject>,
    req: &mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    if req.relation != DeviceRelationType::BusRelations {
        return Ok(DriverStep::Continue);
    }
    if unsafe { get_boot_framebuffer() }.is_some() {
        create_child_with_init(
            device,
            "Firmware display".into(),
            "PLATFORM\\BOOTFB\\0\\Display\\0".into(),
            DeviceIds {
                hardware: vec!["BOOTFB\\Output".into()],
                compatible: vec![],
            },
            Some(DISPLAY_CLASS.into()),
            async {
                Ok(DeviceInit::with_pnp(Some(PnpOps {
                    start_device: Some(start_output),
                    remove: Some(remove),
                    force_remove: Some(force_remove),
                    ..PnpOps::new()
                })))
            },
        )
        .await?;
    }
    Ok(DriverStep::Complete)
}

#[request_handler]
async fn start_output(
    device: &Arc<DeviceObject>,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    DisplayClassClient::register_owned(device, BootOutput)
        .and_then(|()| DisplayClassClient::activate(device))
        .map_err(error)?;
    Ok(DriverStep::Complete)
}

#[lifecycle_handler]
async fn remove(_device: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    unsafe { withdraw_boot_framebuffer() };
    Ok(())
}

#[lifecycle_handler]
async fn force_remove(
    _device: &Arc<DeviceObject>,
    _cause: &RemovalCause,
) -> Result<(), KernelError> {
    unsafe { withdraw_boot_framebuffer() };
    Ok(())
}
