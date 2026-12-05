#![no_std]
#![no_main]

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::str;
use core::mem::size_of;
use core::slice::from_raw_parts;
use device_tree::{DeviceTree, Node};
use kernel_api::request_handler;
use kernel_api::device::{DevNode, DeviceInit, DeviceObject, DriverObject};
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::kernel_types::fdt::FdtHeader;
use kernel_api::kernel_types::pnp::DeviceIds;
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, PnpOp, PnpOps, QueryDeviceRelations, QueryId, QueryIdType,
    QueryResources, ResourceDescriptor, ResourceSet, StartDevice, driver_set_evt_device_add,
    get_device_tree_blob, pnp_create_child_devnode_and_pdo_with_init,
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
    tree: Once<Arc<DeviceTree>>,
}

#[repr(C)]
pub struct DtPdoExt {
    tree: Arc<DeviceTree>,
    path: String,
    resources: Vec<ResourceDescriptor>,
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    driver_set_evt_device_add(driver, devicetree_device_add);
    Ok(())
}

pub extern "C" fn devicetree_device_add(
    _driver: &Arc<DriverObject>,
    dev_init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    let mut pnp = PnpOps::new();
    pnp.start_device.set(devicetree_start);
    pnp.query_device_relations.set(devicetree_query_devrels);
    dev_init.set_dev_ext_default::<DevTreeExt>();
    dev_init.pnp_ops = Some(pnp);
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn devicetree_start<'req, 'data, 'b>(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &'b mut StartDevice,
) -> Result<DriverStep, KernelError> {
    if has_lower_dt_pdo(device) {
        return Ok(DriverStep::Complete);
    }

    let Ok(ext) = device.try_devext::<DevTreeExt>() else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    if ext.tree.get().is_some() {
        return Ok(DriverStep::Complete);
    }

    let Some(blob) = fdt_blob() else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    let tree = match DeviceTree::load(blob) {
        Ok(tree) => tree,
        Err(_) => return Err(error(DriverErrorKind::InvalidParameter)),
    };

    ext.tree.call_once(|| Arc::new(tree));
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn devicetree_query_devrels<'req, 'data, 'b>(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &'b mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    if req.relation != DeviceRelationType::BusRelations {
        return Ok(DriverStep::Continue);
    }

    let Some(parent_dn) = device.dev_node.get().and_then(|dn| dn.upgrade()) else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    let Some((tree, path)) = enumeration_context(device) else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    let Some(node) = tree.find(&path) else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    for child in node.children.iter() {
        create_dt_child(&parent_dn, &tree, &path, node, child);
    }

    Ok(DriverStep::Complete)
}

fn has_lower_dt_pdo(device: &Arc<DeviceObject>) -> bool {
    device
        .lower_device
        .read()
        .as_ref()
        .and_then(|lower| lower.try_devext::<DtPdoExt>().ok())
        .is_some()
}

fn enumeration_context(device: &Arc<DeviceObject>) -> Option<(Arc<DeviceTree>, String)> {
    if let Ok(ext) = device.try_devext::<DevTreeExt>() {
        if let Some(tree) = ext.tree.get() {
            return Some((tree.clone(), "/".to_string()));
        }
    }

    let lower = device.lower_device.read();
    let lower = lower.as_ref()?;
    let pdo = lower.try_devext::<DtPdoExt>().ok()?;
    Some((pdo.tree.clone(), pdo.path.clone()))
}

fn fdt_blob() -> Option<&'static [u8]> {
    let ptr = get_device_tree_blob()?;
    if ptr.is_null() {
        return None;
    }

    let header = unsafe { &*ptr };
    if header.magic() != FdtHeader::MAGIC {
        return None;
    }

    let len = header.total_size() as usize;
    if len < size_of::<FdtHeader>() {
        return None;
    }

    Some(unsafe { from_raw_parts(ptr.cast::<u8>(), len) })
}

fn create_dt_child(
    parent_dn: &Arc<DevNode>,
    tree: &Arc<DeviceTree>,
    parent_path: &str,
    parent_node: &Node,
    node: &Node,
) {
    let path = join_path(parent_path, &node.name);
    let instance_path = instance_path_for(&path);
    if child_exists(parent_dn, &instance_path) {
        return;
    }

    let ids = ids_for_node(node);
    let resources = resources_for_node(tree, parent_node, node, &path);

    let mut pnp = PnpOps::new();
    pnp.query_id.set(dt_pdo_query_id);
    pnp.query_resources.set(dt_pdo_query_resources);
    pnp.query_device_relations.set(dt_pdo_query_devrels);
    pnp.start_device.set(dt_pdo_start);

    let mut init = DeviceInit::with_pnp(Some(pnp));
    init.set_dev_ext_from(DtPdoExt {
        tree: tree.clone(),
        path,
        resources,
    });

    let _ = pnp_create_child_devnode_and_pdo_with_init(
        parent_dn,
        node.name.clone(),
        instance_path,
        ids,
        None,
        init,
    );
}

#[request_handler]
pub async fn dt_pdo_query_id<'req, 'data, 'b>(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &'b mut QueryId,
) -> Result<DriverStep, KernelError> {
    kernel_api::pnp::query_stored_device_id(dev, req)
}

#[request_handler]
pub async fn dt_pdo_query_resources<'req, 'data, 'b>(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &'b mut QueryResources,
) -> Result<DriverStep, KernelError> {
    let Ok(ext) = dev.try_devext::<DtPdoExt>() else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    req.resources = ResourceSet::Descriptors(ext.resources.clone());

    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn dt_pdo_query_devrels<'req, 'data, 'b>(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &'b mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    if req.relation != DeviceRelationType::BusRelations {
        return Ok(DriverStep::Continue);
    }

    let Ok(ext) = dev.try_devext::<DtPdoExt>() else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };
    let Some(parent_dn) = dev.dev_node.get().and_then(|dn| dn.upgrade()) else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };
    let Some(node) = ext.tree.find(&ext.path) else {
        return Err(error(DriverErrorKind::NoSuchDevice));
    };

    for child in node.children.iter() {
        create_dt_child(&parent_dn, &ext.tree, &ext.path, node, child);
    }

    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn dt_pdo_start<'req, 'data, 'b>(
    _dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &'b mut StartDevice,
) -> Result<DriverStep, KernelError> {
    Ok(DriverStep::Complete)
}

fn child_exists(parent: &Arc<DevNode>, instance_path: &str) -> bool {
    parent
        .children
        .read()
        .iter()
        .any(|child| child.instance_path == instance_path)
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

fn resources_for_node(tree: &DeviceTree, parent: &Node, node: &Node, path: &str) -> Vec<ResourceDescriptor> {
    let mut entries = Vec::<ResourceDescriptor>::new();
    append_reg_entries(&mut entries, parent, node);
    append_interrupt_entries(&mut entries, tree, node, path);
    entries
}

fn append_reg_entries(entries: &mut Vec<ResourceDescriptor>, parent: &Node, node: &Node) {
    let Some(raw) = node.prop_raw("reg") else {
        return;
    };

    let address_cells = prop_u32(parent, "#address-cells").unwrap_or(2) as usize;
    let size_cells = prop_u32(parent, "#size-cells").unwrap_or(1) as usize;
    let entry_cells = address_cells + size_cells;
    if entry_cells == 0 || address_cells > 2 || size_cells > 2 {
        return;
    }

    let entry_bytes = entry_cells * 4;
    if raw.len() % entry_bytes != 0 { return; }
    let mut offset = 0usize;
    let mut index = 0u32;
    while offset + entry_bytes <= raw.len() {
        let Some(start) = read_cells(raw, offset, address_cells) else {
            return;
        };
        let Some(length) = read_cells(raw, offset + address_cells * 4, size_cells) else {
            return;
        };
        if start.checked_add(length).is_none() { return; }
        entries.push(ResourceDescriptor::memory(index, start, length));
        offset += entry_bytes;
        index += 1;
    }
}

fn find_phandle(node: &Node, handle: u32) -> Option<&Node> {
    if prop_u32(node, "phandle").or_else(|| prop_u32(node, "linux,phandle")) == Some(handle) {
        return Some(node);
    }
    node.children.iter().find_map(|child| find_phandle(child, handle))
}

fn append_interrupt_entries(entries: &mut Vec<ResourceDescriptor>, tree: &DeviceTree, node: &Node, path: &str) {
    let Some(raw) = node.prop_raw("interrupts") else { return; };
    let mut parent_path = path;
    let mut interrupt_parent = prop_u32(node, "interrupt-parent");
    while interrupt_parent.is_none() {
        parent_path = match parent_path.rsplit_once('/') {
            Some(("", _)) if parent_path != "/" => "/",
            Some((parent, _)) => parent,
            None => return,
        };
        interrupt_parent = tree.find(parent_path).and_then(|parent| prop_u32(parent, "interrupt-parent"));
        if parent_path == "/" { break; }
    }
    let Some(controller) = interrupt_parent.and_then(|handle| find_phandle(&tree.root, handle)) else { return; };
    let is_gic = controller.prop_raw("compatible").is_some_and(|raw| {
        raw.split(|byte| *byte == 0).any(|name| matches!(name,
            b"arm,gic-v3" | b"arm,cortex-a15-gic" | b"arm,cortex-a9-gic" | b"arm,gic-400"))
    });
    if !is_gic || prop_u32(controller, "#interrupt-cells") != Some(3) || raw.len() % 12 != 0 {
        return;
    }
    for (index, specifier) in raw.chunks_exact(12).enumerate() {
        let kind = u32::from_be_bytes(specifier[0..4].try_into().unwrap());
        let number = u32::from_be_bytes(specifier[4..8].try_into().unwrap());
        let irq = match kind {
            0 if number < 988 => number + 32,
            1 if number < 16 => number + 16,
            _ => return,
        };
        entries.push(ResourceDescriptor::interrupt(index as u32, u64::from(irq)));
    }
}

fn prop_u32(node: &Node, name: &str) -> Option<u32> {
    node.prop_u32(name).ok()
}

fn read_cells(raw: &[u8], offset: usize, cells: usize) -> Option<u64> {
    if cells == 0 {
        return Some(0);
    }
    if cells > 2 || offset.checked_add(cells * 4).is_none_or(|end| end > raw.len()) {
        return None;
    }

    let mut value = 0u64;
    for i in 0..cells {
        let pos = offset + i * 4;
        let part = u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        value = (value << 32) | part as u64;
    }
    Some(value)
}
