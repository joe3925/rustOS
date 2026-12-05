use acpi::AcpiTables;
use alloc::string::String;
use alloc::sync::Arc;
use kernel_sys::{KernelAcpiHandler, pnp_create_pdo};
use kernel_types::{ClassEventCallback, EvtDriverDeviceAdd, EvtDriverProbeDevice, EvtDriverUnload};
use kernel_types::device::{DevNode, DeviceInit, DeviceObject, DriverObject};
use kernel_types::error::{DriverErrorKind, KernelError};
use kernel_types::fdt::FdtHeader;
use kernel_types::io::IoTarget;
use kernel_types::object_manager::OmError;

pub use kernel_types::pnp::*;

pub fn query_stored_device_id(
    device: &Arc<DeviceObject>,
    request: &mut QueryId,
) -> Result<DriverStep, KernelError> {
    let node = device.dev_node.get().and_then(|node| node.upgrade())
        .ok_or_else(|| crate::error::error(DriverErrorKind::NoSuchDevice))?;
    request.ids.clear();
    match request.id_type {
        QueryIdType::HardwareIds => request.ids.extend(node.ids.hardware.iter().cloned()),
        QueryIdType::CompatibleIds => request.ids.extend(node.ids.compatible.iter().cloned()),
        QueryIdType::InstanceId => request.ids.push(node.instance_path.clone()),
        QueryIdType::DeviceId => {
            let id = node.ids.hardware.first()
                .ok_or_else(|| crate::error::error(DriverErrorKind::NoSuchDevice))?;
            request.ids.push(id.clone());
        }
    }
    Ok(DriverStep::Complete)
}

pub mod io {
    pub use kernel_routing::io::{
        resolve_target, send_down_stack, send_next_lower, send_to_device, send_to_stack_top,
    };
}

pub mod pnp {
    pub use kernel_routing::pnp::{
        resolve_target, send_down_stack, send_next_lower, send_to_device, send_to_stack_top,
    };
}

pub fn create_pdo(
    parent: &Arc<DevNode>,
    name: String,
    instance_path: String,
    ids: DeviceIds,
    class: Option<String>,
) -> (Arc<DevNode>, Arc<DeviceObject>) {
    unsafe { pnp_create_pdo(parent, name, instance_path, ids, class) }
}

pub fn pnp_create_child_devnode_and_pdo_with_init(
    parent: &Arc<DevNode>,
    name: String,
    instance_path: String,
    ids: DeviceIds,
    class: Option<String>,
    init: DeviceInit,
) -> (Arc<DevNode>, Arc<DeviceObject>) {
    unsafe {
        kernel_sys::pnp_create_child_devnode_and_pdo_with_init(
            parent,
            name,
            instance_path,
            ids,
            class,
            init,
        )
    }
}

pub async fn pnp_bind_and_start(dn: &Arc<DevNode>) -> Result<(), KernelError> {
    unsafe { kernel_sys::pnp_bind_and_start(dn).await }
}

pub fn pnp_get_device_target(instance_path: &str) -> Option<IoTarget> {
    unsafe { kernel_sys::pnp_get_device_target(instance_path) }
}

pub async fn pnp_set_preferred_function_driver(
    instance_path: &str,
    driver_name: &str,
) -> Result<(), KernelError> {
    unsafe { kernel_sys::pnp_set_preferred_function_driver(instance_path, driver_name).await }
}

pub fn pnp_create_control_device_with_init(name: String, init: DeviceInit) -> Arc<DeviceObject> {
    unsafe { kernel_sys::pnp_create_control_device_with_init(name, init) }
}

pub fn pnp_create_control_device_and_link(
    name: String,
    init: DeviceInit,
    link: String,
) -> Arc<DeviceObject> {
    unsafe { kernel_sys::pnp_create_control_device_and_link(name, init, link) }
}

pub fn pnp_create_symlink(
    link: String,
    target: String,
) -> Result<(), OmError> {
    unsafe { kernel_sys::pnp_create_symlink(link, target) }
}

pub fn pnp_replace_symlink(
    link: String,
    target: String,
) -> Result<(), OmError> {
    unsafe { kernel_sys::pnp_replace_symlink(link, target) }
}

pub fn pnp_create_device_symlink_top(
    instance_path: String,
    link_path: String,
) -> Result<(), OmError> {
    unsafe { kernel_sys::pnp_create_device_symlink_top(instance_path, link_path) }
}

pub fn pnp_remove_symlink(link_path: String) -> Result<(), DriverErrorKind> {
    unsafe { kernel_sys::pnp_remove_symlink(link_path) }
}

pub fn pnp_add_class_listener(
    class: String,
    callback: ClassEventCallback,
    dev_obj: &Arc<DeviceObject>,
) {
    unsafe { kernel_sys::pnp_add_class_listener(class, callback, dev_obj) }
}

#[inline]
pub fn driver_set_evt_device_add(driver: &Arc<DriverObject>, callback: EvtDriverDeviceAdd) {
    *driver.evt_device_add.write() = Some(callback);
}

#[inline]
pub fn driver_set_evt_probe_device(driver: &Arc<DriverObject>, callback: EvtDriverProbeDevice) {
    *driver.evt_probe_device.write() = Some(callback);
}

#[inline]
pub fn driver_set_evt_driver_unload(driver: &Arc<DriverObject>, callback: EvtDriverUnload) {
    *driver.evt_driver_unload.write() = Some(callback);
}

pub fn get_acpi_tables() -> Arc<AcpiTables<KernelAcpiHandler>> {
    let rsdp = get_rsdp().expect("ACPI tables were not supplied by bootloader");
    let tables = unsafe {
        AcpiTables::from_rsdp(KernelAcpiHandler::default(), rsdp as usize)
            .expect("failed to parse ACPI")
    };
    Arc::new(tables)
}

pub fn get_rsdp() -> Option<u64> {
    match unsafe { kernel_sys::get_rsdp() } {
        0 => None,
        addr => Some(addr),
    }
}

pub fn get_device_tree_blob() -> Option<*const FdtHeader> {
    unsafe { kernel_sys::get_device_tree_blob() }
}
