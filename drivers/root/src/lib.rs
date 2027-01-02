#![no_std]
#![no_main]

use alloc::vec;
use alloc::string::ToString;
use alloc::sync::Arc;
use kernel_api::request_handler;
use kernel_api::device::{DeviceInit, DeviceObject, DriverObject};
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::kernel_types::pnp::{DeviceIds, RemovalCause, RemovalError};
use kernel_api::lifecycle_handler;
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, PnpOps, QueryDeviceRelations, StartDevice,
    get_boot_framebuffer, get_device_tree, get_rsdp,
    create_child_with_init,
};
use kernel_api::util::panic_common;
#[cfg(not(test))]
use core::panic::PanicInfo;

extern crate alloc;

static MOD_NAME: &str = env!("CARGO_PKG_NAME");

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    driver.set_device_add(root_device_add);
    Ok(())
}

pub extern "C" fn root_device_add(
    _driver: &Arc<DriverObject>,
    dev_init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    let mut pnp = PnpOps::new();
    pnp.remove = Some(remove);
    pnp.force_remove = Some(force_remove);
    pnp.start_device = Some(root_start);
    pnp.query_device_relations = Some(root_query_devrels);
    dev_init.pnp_ops = Some(pnp);
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn root_start(
    _device: &Arc<DeviceObject>,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn root_query_devrels(
    device: &Arc<DeviceObject>,
    req: &mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    if req.relation != DeviceRelationType::BusRelations {
        return Ok(DriverStep::Continue);
    }

    if device.devnode().is_none() {
        return Err(error(DriverErrorKind::NoSuchDevice));
    }

    for (present, name, instance, hardware, compatible) in [
        (unsafe { get_boot_framebuffer() }.is_some(), "BootFB", "PLATFORM\\BOOTFB\\0", "PLATFORM\\BOOTFB", None),
        (true, "RAM display", "PLATFORM\\RAMDISPLAY\\0", "PLATFORM\\RAMDISPLAY", None),
        (get_rsdp().is_some(), "ACPI", "ACPI\\ROOT\\0", "ACPI\\ROOT", None),
        (get_device_tree().map_err(error)?.is_some(), "devicetree", "FDT\\ROOT\\0", "FDT\\ROOT", Some("OF\\root")),
    ] {
        if !present {
            continue;
        }
        let ids = DeviceIds {
            hardware: vec![hardware.to_string()],
            compatible: compatible.into_iter().map(ToString::to_string).collect(),
        };
        create_child_with_init(
            device,
            name.to_string(),
            instance.to_string(),
            ids,
            None,
            async {
                Ok(DeviceInit::with_pnp(Some(PnpOps {
                    remove: Some(remove),
                    force_remove: Some(force_remove),
                    ..PnpOps::new()
                })))
            },
        ).await?;
    }

    Ok(DriverStep::Complete)
}

#[lifecycle_handler]
async fn remove(_device: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    Ok(())
}

#[lifecycle_handler]
async fn force_remove(_device: &Arc<DeviceObject>, _cause: &RemovalCause) -> Result<(), KernelError> {
    Ok(())
}
