#![no_std]
#![no_main]

use alloc::vec;
use alloc::string::ToString;
use alloc::sync::Arc;
use kernel_api::request_handler;
use kernel_api::device::{DeviceInit, DeviceObject, DriverObject};
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::kernel_types::pnp::DeviceIds;
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, PnpOp, PnpOps, QueryDeviceRelations, StartDevice,
    get_device_tree_blob, get_rsdp,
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
    pnp.start_device.set(root_start);
    pnp.query_device_relations.set(root_query_devrels);
    dev_init.pnp_ops = Some(pnp);
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn root_start(
    _device: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn root_query_devrels(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    if req.relation != DeviceRelationType::BusRelations {
        return Ok(DriverStep::Continue);
    }

    let Some(root_dn) = device.dev_node.get().and_then(|dn| dn.upgrade()) else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    for (present, name, instance, hardware, compatible) in [
        (get_rsdp().is_some(), "ACPI", "ACPI\\ROOT\\0", "ACPI\\ROOT", None),
        (get_device_tree_blob().is_some(), "devicetree", "FDT\\ROOT\\0", "FDT\\ROOT", Some("OF\\root")),
    ] {
        if !present {
            continue;
        }
        let ids = DeviceIds {
            hardware: vec![hardware.to_string()],
            compatible: compatible.into_iter().map(ToString::to_string).collect(),
        };
        let _ = create_child_with_init(
            &root_dn,
            name.to_string(),
            instance.to_string(),
            ids,
            None,
            DeviceInit::with_pnp(Some(PnpOps::new())),
        );
    }

    Ok(DriverStep::Complete)
}
