#![no_std]
#![no_main]

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::str;
use kernel_api::{println, request_handler};
use kernel_api::device::{DeviceInit, DeviceObject, DriverObject};
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::kernel_types::fdt::{DeviceTree, Node, ResourceError, interrupts, registers};
use kernel_api::kernel_types::pnp::{DeviceIds, RemovalCause, RemovalError};
use kernel_api::lifecycle_handler;
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, PnpOp, PnpOps, QueryDeviceRelations, QueryId,
    QueryResources, ResourceDescriptor, ResourceSet, StartDevice, get_device_tree, create_child_with_init,
    query_stored_device_id,
};
use kernel_api::util::panic_common;
use spin::Once;
#[cfg(not(test))]
use core::panic::PanicInfo;

extern crate alloc;


static MOD_NAME: &str = env!("CARGO_PKG_NAME");

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}

#[repr(C)]
#[derive(Default)]
pub struct DevTreeExt {
    tree: Once<&'static DeviceTree>,
}

#[repr(C)]
pub struct DtPdoExt {
    tree: &'static DeviceTree,
    path: String,
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    driver.set_device_add(devicetree_device_add);
    Ok(())
}

pub extern "C" fn devicetree_device_add(
    _driver: &Arc<DriverObject>,
    dev_init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    let mut pnp = PnpOps::new();
    pnp.remove = Some(remove);
    pnp.force_remove = Some(force_remove);
    pnp.start_device.set(devicetree_start);
    pnp.query_device_relations.set(devicetree_query_devrels);
    dev_init.set_dev_ext_default::<DevTreeExt>();
    dev_init.pnp_ops = Some(pnp);
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn devicetree_start(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    if has_lower_dt_pdo(device) {
        return Ok(DriverStep::Complete);
    }

    let Ok(ext) = device.try_devext::<DevTreeExt>() else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    let tree = get_device_tree().map_err(error)?.ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;
    ext.tree.call_once(|| tree);
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn devicetree_query_devrels(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    if req.relation != DeviceRelationType::BusRelations {
        return Ok(DriverStep::Continue);
    }

    if device.devnode().is_none() {
        return Err(error(DriverErrorKind::NoSuchDevice));
    }

    let Some((tree, path)) = enumeration_context(device) else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    let Some(node) = tree.find(&path) else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    for child in node.children.iter() {
        create_dt_child(device, tree, &path, child).await?;
    }

    Ok(DriverStep::Complete)
}

fn has_lower_dt_pdo(device: &Arc<DeviceObject>) -> bool {
    device.lower().is_some_and(|lower| lower.try_devext::<DtPdoExt>().is_ok())
}

fn enumeration_context(device: &Arc<DeviceObject>) -> Option<(&'static DeviceTree, String)> {
    if let Ok(ext) = device.try_devext::<DevTreeExt>() {
        if let Some(tree) = ext.tree.get() {
            return Some((*tree, "/".to_string()));
        }
    }

    let lower = device.lower()?;
    let pdo = lower.try_devext::<DtPdoExt>().ok()?;
    Some((pdo.tree, pdo.path.clone()))
}

async fn create_dt_child(
    parent_dn: &Arc<DeviceObject>,
    tree: &'static DeviceTree,
    parent_path: &str,
    node: &Node,
) -> Result<(), KernelError> {
    let path = join_path(parent_path, &node.name);
    let instance_path = instance_path_for(&path);

    let ids = ids_for_node(node);

    create_child_with_init(
        parent_dn,
        node.name.clone(),
        instance_path,
        ids,
        None,
        async {
            let mut pnp = PnpOps::new();
            pnp.remove = Some(remove);
            pnp.force_remove = Some(force_remove);
            pnp.query_id.set(dt_pdo_query_id);
            pnp.query_resources.set(dt_pdo_query_resources);
            pnp.query_device_relations.set(dt_pdo_query_devrels);
            pnp.start_device.set(dt_pdo_start);

            let mut init = DeviceInit::with_pnp(Some(pnp));
            init.set_dev_ext_from(DtPdoExt {
                tree,
                path,
            });
            Ok(init)
        },
    ).await?;
    Ok(())
}

#[request_handler]
pub async fn dt_pdo_query_id(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut QueryId,
) -> Result<DriverStep, KernelError> {
    query_stored_device_id(dev, req)
}

#[request_handler]
pub async fn dt_pdo_query_resources(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut QueryResources,
) -> Result<DriverStep, KernelError> {
    let Ok(ext) = dev.try_devext::<DtPdoExt>() else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    let node = ext.tree.find(&ext.path).ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;
    let report = |failure| {
        println!("[FDT] {} resource error {:?}", ext.path, failure);
        error(match failure {
            ResourceError::Malformed => DriverErrorKind::InvalidParameter,
            _ => DriverErrorKind::NotImplemented,
        })
    };
    let registers = registers(ext.tree, node).map_err(report)?;
    let interrupts = interrupts(ext.tree, node).map_err(report)?;
    let mut resources = Vec::with_capacity(registers.len() + interrupts.len());
    for (index, reg) in registers.into_iter().enumerate() {
        resources.push(ResourceDescriptor::memory(index as u32, reg.address, reg.length));
    }
    for (index, irq) in interrupts.into_iter().enumerate() {
        resources.push(ResourceDescriptor::interrupt(index as u32, irq.number.into(), irq.flags));
    }
    req.resources = ResourceSet::Descriptors(resources);

    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn dt_pdo_query_devrels(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    if req.relation != DeviceRelationType::BusRelations {
        return Ok(DriverStep::Continue);
    }

    let Ok(ext) = dev.try_devext::<DtPdoExt>() else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };
    if dev.devnode().is_none() {
        return Err(error(DriverErrorKind::NoSuchDevice));
    }
    let Some(node) = ext.tree.find(&ext.path) else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    for child in node.children.iter() {
        create_dt_child(dev, ext.tree, &ext.path, child).await?;
    }

    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn dt_pdo_start(
    _dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    Ok(DriverStep::Complete)
}

fn ids_for_node(node: &Node) -> DeviceIds {
    let compatibles = compatible_strings(node);
    let mut hardware = Vec::new();
    let mut compatible = Vec::new();

    if let Some(first) = compatibles.first() {
        hardware.push(of_id(first));
        compatible.extend(compatibles.iter().skip(1).map(|s| of_id(s)));
    } else if !node.children.is_empty() {
        hardware.push("FDT\\BUS".to_string());
    } else {
        hardware.push(format!("FDT\\{}", sanitize_id(node_base_name(&node.name))));
    }

    if !node.children.is_empty() && !compatible.iter().any(|id| id == "FDT\\BUS") {
        compatible.push("FDT\\BUS".to_string());
    }
    compatible.push("FDT\\NODE".to_string());

    DeviceIds {
        hardware,
        compatible,
    }
}

fn compatible_strings(node: &Node) -> Vec<String> {
    let Some(raw) = node.prop_raw("compatible") else {
        return Vec::new();
    };

    raw.split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| str::from_utf8(s).ok())
        .map(ToString::to_string)
        .collect()
}

fn of_id(compatible: &str) -> String {
    format!("OF\\{}", sanitize_id(compatible))
}

fn node_base_name(name: &str) -> &str {
    name.split('@').next().unwrap_or(name)
}

fn sanitize_id(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '/' | ':' => out.push('_'),
            _ => out.push(ch),
        }
    }
    out
}

fn join_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

fn instance_path_for(path: &str) -> String {
    if path == "/" {
        return "FDT\\ROOT\\0".to_string();
    }

    let mut out = String::from("FDT");
    for comp in path.trim_start_matches('/').split('/') {
        out.push('\\');
        out.push_str(&sanitize_instance_component(comp));
    }
    out
}

fn sanitize_instance_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '/' => out.push('_'),
            _ => out.push(ch),
        }
    }
    out
}

#[lifecycle_handler]
async fn remove(_device: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    Ok(())
}

#[lifecycle_handler]
async fn force_remove(_device: &Arc<DeviceObject>, _cause: &RemovalCause) -> Result<(), KernelError> {
    Ok(())
}
