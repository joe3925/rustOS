use core::future::Future;
use kernel_types::async_ffi::{AbiFuture, FutureExt};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_sys::pnp_raise_device_error;
use kernel_types::ClassEventCallback;
use kernel_types::device::{DevNode, DeviceInit, DeviceObject, DriverObject};
use kernel_types::error::{DriverErrorKind, KernelError};
use kernel_types::fdt::DeviceTree;
use kernel_types::io::IoTarget;
use kernel_types::object_manager::OmError;

pub use kernel_types::pnp::*;
pub use kernel_sys::{get_boot_framebuffer, register_boot_display_adapter, release_boot_framebuffer, withdraw_boot_framebuffer, prepare_boot_framebuffer, retire_boot_framebuffer, register_device_memory, revoke_device_memory};

pub fn raise_device_error(
    device: &Arc<DeviceObject>,
    error: KernelError,
    source: DeviceErrorSource,
    handling: DeviceErrorHandling,
) -> Result<u64, DriverErrorKind> {
    unsafe { pnp_raise_device_error(device, error, source, handling) }
}

pub fn restart_devices(instance_paths: Vec<String>) -> AbiFuture<'static, Result<(), KernelError>> {
    unsafe { kernel_sys::pnp_restart_devices(instance_paths) }
}

pub fn request_driver_unload(name: String) -> AbiFuture<'static, Result<DriverUnloadResult, KernelError>> {
    unsafe { kernel_sys::pnp_request_driver_unload(name) }
}

pub fn request_removal(node: &Arc<DevNode>) -> AbiFuture<'static, Result<Arc<RemovalReport>, KernelError>> {
    unsafe { kernel_sys::pnp_request_removal(node) }
}

pub fn report_disconnection(
    enumerator: &Arc<DeviceObject>,
    node: &Arc<DevNode>,
) -> AbiFuture<'static, Result<Arc<RemovalReport>, KernelError>> {
    unsafe { kernel_sys::pnp_report_disconnection(enumerator, node) }
}

pub fn invalidate_device_relations(
    device: &Arc<DeviceObject>,
    relation: DeviceRelationType,
) -> AbiFuture<'static, Result<(), KernelError>> {
    unsafe { kernel_sys::pnp_invalidate_device_relations(device, relation) }
}

pub fn query_stored_device_id(
    device: &Arc<DeviceObject>,
    request: &mut QueryId,
) -> Result<DriverStep, KernelError> {
    let node = device.devnode()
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

pub async fn create_child_with_init(
    parent: &Arc<DeviceObject>,
    name: String,
    instance_path: String,
    ids: DeviceIds,
    class: Option<String>,
    init: impl Future<Output = Result<DeviceInit, KernelError>> + Send,
) -> Result<(Arc<DevNode>, Arc<DeviceObject>), KernelError> {
    unsafe {
        kernel_sys::pnp_create_child_devnode_and_pdo_with_init(
            parent, name, instance_path, ids, class, init.into_abi(),
        ).await
    }
}

pub async fn bind_and_start(dn: &Arc<DevNode>) -> Result<(), KernelError> {
    unsafe { kernel_sys::pnp_bind_and_start(dn).await }
}

pub fn get_device_target(instance_path: &str) -> Option<IoTarget> {
    unsafe { kernel_sys::pnp_get_device_target(instance_path) }
}

pub async fn set_preferred_function_driver(
    instance_path: &str,
    driver_name: &str,
) -> Result<(), KernelError> {
    unsafe { kernel_sys::pnp_set_preferred_function_driver(instance_path, driver_name).await }
}

pub fn create_control_device_with_init(driver: &Arc<DriverObject>, name: String, init: DeviceInit) -> Result<Arc<DeviceObject>, KernelError> {
    unsafe { kernel_sys::pnp_create_control_device_with_init(driver, name, init) }
}

pub fn create_control_device_and_link(
    driver: &Arc<DriverObject>,
    name: String,
    init: DeviceInit,
    link: String,
) -> Result<Arc<DeviceObject>, KernelError> {
    unsafe { kernel_sys::pnp_create_control_device_and_link(driver, name, init, link) }
}

pub fn create_symlink(
    link: String,
    target: String,
) -> Result<(), OmError> {
    unsafe { kernel_sys::pnp_create_symlink(link, target) }
}

pub fn replace_symlink(
    link: String,
    target: String,
) -> Result<(), OmError> {
    unsafe { kernel_sys::pnp_replace_symlink(link, target) }
}

pub fn create_device_symlink_top(
    instance_path: String,
    link_path: String,
) -> Result<(), OmError> {
    unsafe { kernel_sys::pnp_create_device_symlink_top(instance_path, link_path) }
}

pub fn remove_symlink(link_path: String) -> Result<(), DriverErrorKind> {
    unsafe { kernel_sys::pnp_remove_symlink(link_path) }
}

pub fn add_class_listener(
    class: String,
    callback: ClassEventCallback,
    dev_obj: &Arc<DeviceObject>,
) {
    unsafe { kernel_sys::pnp_add_class_listener(class, callback, dev_obj) }
}

pub fn get_rsdp() -> Option<u64> {
    match unsafe { kernel_sys::get_rsdp() } {
        0 => None,
        addr => Some(addr),
    }
}

pub fn get_device_tree() -> Result<Option<&'static DeviceTree>, DriverErrorKind> {
    unsafe { kernel_sys::get_device_tree() }
}
