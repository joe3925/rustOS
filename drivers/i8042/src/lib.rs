#![cfg(target_arch = "x86_64")]
#![no_std]
#![no_main]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use spin::Once;
use i8042::probe_i8042;
use kernel_api::request_handler;
use kernel_api::device::{DevNode, DeviceInit, DeviceObject, DriverObject};
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::kernel_types::pnp::{DeviceIds, RemovalCause, RemovalError};
use kernel_api::lifecycle_handler;
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, PnpOp, PnpOps, QueryDeviceRelations, QueryId, QueryIdType,
    StartDevice, create_child_with_init,
};
#[cfg(not(test))]
use kernel_api::util::panic_common;

extern crate alloc;

pub mod i8042;
static MOD_NAME: &str = option_env!("CARGO_PKG_NAME").unwrap_or(module_path!());
#[panic_handler]
#[cfg(not(test))]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}
#[repr(C)]
pub struct DevExt {
    ports: Once<(bool, bool)>,
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(
    driver: &Arc<DriverObject>,
) -> Result<(), KernelError> {
    driver.set_device_add(ps2_device_add);
    Ok(())
}

pub extern "C" fn ps2_device_add(
    _driver: &Arc<DriverObject>,
    dev_init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    let mut pnp = PnpOps::new();
    pnp.remove = Some(remove);
    pnp.force_remove = Some(force_remove);
    pnp.start_device.set(ps2_start);
    pnp.query_device_relations.set(ps2_query_devrels);

    dev_init.pnp_ops = Some(pnp);
    dev_init.set_dev_ext_from(DevExt {
        ports: Once::new(),
    });
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn ps2_start(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    if let Ok(ext) = dev.try_devext::<DevExt>() {
        ext.ports.call_once(|| unsafe { probe_i8042() });
    } else {
        return Err(error(
            DriverErrorKind::NoSuchDevice,
        ));
    }
    Ok(DriverStep::Continue)
}

#[request_handler]
pub async fn ps2_query_devrels(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    let relation = req.relation;
    if relation != DeviceRelationType::BusRelations {
        return Err(error(
            DriverErrorKind::NotImplemented,
        ));
    }

    let devnode: Arc<DevNode> = match device.devnode() {
        Some(dn) => dn,
        None => {
            return Err(error(
                DriverErrorKind::NoSuchDevice,
            ));
        }
    };

    let ext = match device.try_devext::<DevExt>() {
        Ok(g) => g,
        Err(_) => {
            return Err(error(
                DriverErrorKind::NoSuchDevice,
            ));
        }
    };

    let &(have_kbd, have_mouse) = ext.ports.get().ok_or_else(|| error(DriverErrorKind::DeviceNotReady))?;
    if have_kbd {
        make_child_pdo(
            device,
            "I8042\\PNP0303",
            &["PS2\\Keyboard"],
            &["INPUT\\Keyboard", "INPUT\\GenericKbd"],
            "\\I8042\\Kbd0",
            "\\Device\\Ps2Keyboard",
        ).await?;
    }
    if have_mouse {
        make_child_pdo(
            device,
            "I8042\\PNP0F13",
            &["PS2\\Mouse"],
            &["INPUT\\Pointer", "INPUT\\GenericMouse"],
            "\\I8042\\Mouse0",
            "\\Device\\Ps2Mouse",
        ).await?;
    }

    Ok(DriverStep::Complete)
}

async fn make_child_pdo(
    parent: &Arc<DeviceObject>,
    hw_primary: &str,
    hw_extra: &[&str],
    compat: &[&str],
    instance_id: &str,
    name: &str,
) -> Result<(), KernelError> {
    let ids = DeviceIds {
        hardware: {
            let mut v = Vec::with_capacity(1 + hw_extra.len());
            v.push(hw_primary.into());
            for s in hw_extra {
                v.push((*s).into());
            }
            v
        },
        compatible: compat.iter().map(|s| (*s).into()).collect(),
    };

    create_child_with_init(
        parent,
        name.into(),
        instance_id.into(),
        ids,
        None,
        async {
            let mut vt = PnpOps::new();
            vt.remove = Some(remove);
            vt.force_remove = Some(force_remove);
            vt.query_id.set(ps2_child_query_id);
            vt.start_device.set(ps2_child_start);

            let child_init = DeviceInit::with_pnp(Some(vt));
            Ok(child_init)
        },
    ).await?;
    Ok(())
}

#[request_handler]
async fn ps2_child_query_id(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut QueryId,
) -> Result<DriverStep, KernelError> {
    kernel_api::pnp::query_stored_device_id(dev, req)
}

#[request_handler]
async fn ps2_child_start(
    _dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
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
