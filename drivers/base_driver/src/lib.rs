#![no_std]
#![no_main]
use alloc::sync::Arc;
use core::panic::PanicInfo;
use kernel_api::{println, request_handler};
use kernel_api::util::panic_common;
use kernel_api::device::{DeviceInit, DeviceObject, DriverObject};
use kernel_api::error::KernelError;
use kernel_api::pnp::{DriverStep, PnpOp, PnpOps, StartDevice, driver_set_evt_device_add};

extern crate alloc;
#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(env!("CARGO_PKG_NAME"), info)
}
#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    println!("BaseBusDriver: DriverEntry called.");
    driver_set_evt_device_add(driver, bus_driver_device_add);
    Ok(())
}

pub extern "C" fn bus_driver_device_add(
    _driver: &Arc<DriverObject>,
    dev_init_ptr: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    let mut pnp_ops = PnpOps::new();
    println!("BaseBusDriver: EvtDeviceAdd called.");
    pnp_ops.start_device.set(bus_driver_prepare_hardware);
    dev_init_ptr.pnp_ops = Some(pnp_ops);
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn bus_driver_prepare_hardware<'req, 'data, 'b>(
    _device: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &'b mut StartDevice,
) -> Result<DriverStep, KernelError> {
    println!("BaseBusDriver: EvtDevicePrepareHardware called.");
    Ok(DriverStep::Complete)
}
