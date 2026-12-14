use alloc::vec::Vec;
use core::ptr;
pub use device_tree::{DeviceTree, Node};
pub use kernel_abi::FdtHeader;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceError {
    Malformed,
    UnsupportedAddressSpace,
    UnmappedAddress,
    UnsupportedInterruptDomain,
}

pub struct Register {
    pub address: u64,
    pub length: u64,
}

pub struct Interrupt {
    pub number: u32,
    pub flags: u32,
}

pub fn compatible_node<'a>(node: &'a Node, compatible: &[u8]) -> Option<&'a Node> {
    if node.prop_raw("compatible").is_some_and(|raw| {
        raw.split(|byte| *byte == 0).any(|name| name == compatible)
    }) {
        return Some(node);
    }
    node.children.iter().find_map(|child| compatible_node(child, compatible))
}

pub fn property_u32(node: &Node, key: &str) -> Result<Option<u32>, ResourceError> {
    node.prop_raw(key).map(|raw| {
        raw.as_slice().try_into().map(u32::from_be_bytes).map_err(|_| ResourceError::Malformed)
    }).transpose()
}

pub fn read_cells(raw: &mut &[u8], count: u32) -> Result<u64, ResourceError> {
    if count > 2 {
        return Err(ResourceError::UnsupportedAddressSpace);
    }
    let bytes = raw.split_off(..count as usize * 4).ok_or(ResourceError::Malformed)?;
    Ok(bytes.as_chunks::<4>().0.iter().fold(0u64, |value, cell| {
        (value << 32) | u64::from(u32::from_be_bytes(*cell))
    }))
}

fn ancestors<'a>(root: &'a Node, node: &Node, parents: &mut Vec<&'a Node>) -> bool {
    if ptr::eq(root, node) {
        return true;
    }
    parents.push(root);
    if root.children.iter().any(|child| ancestors(child, node, parents)) {
        return true;
    }
    parents.pop();
    false
}

pub fn registers(tree: &DeviceTree, node: &Node) -> Result<Vec<Register>, ResourceError> {
    let mut result = Vec::new();
    let Some(raw) = node.prop_raw("reg") else { return Ok(result) };
    let mut parents = Vec::new();
    if !ancestors(&tree.root, node, &mut parents) || raw.is_empty() {
        return Err(ResourceError::Malformed);
    }
    let parent = parents.last().ok_or(ResourceError::Malformed)?;
    let mut address_cells = property_u32(parent, "#address-cells")?.unwrap_or(2);
    let size_cells = property_u32(parent, "#size-cells")?.unwrap_or(1);
    if !(1..=2).contains(&address_cells) || !(1..=2).contains(&size_cells) {
        return Err(ResourceError::UnsupportedAddressSpace);
    }
    let mut data = raw.as_slice();
    while !data.is_empty() {
        let address = read_cells(&mut data, address_cells)?;
        let length = read_cells(&mut data, size_cells)?;
        let end = address.checked_add(length).ok_or(ResourceError::Malformed)?;
        if address_cells == 1 && end > 1u64 << 32 {
            return Err(ResourceError::Malformed);
        }
        result.push(Register { address, length });
    }
    for pair in parents.windows(2).rev() {
        let [parent, bus] = *pair else { unreachable!() };
        let parent_cells = property_u32(parent, "#address-cells")?.unwrap_or(2);
        let size_cells = property_u32(bus, "#size-cells")?.unwrap_or(1);
        if !(1..=2).contains(&parent_cells) || !(1..=2).contains(&size_cells) {
            return Err(ResourceError::UnsupportedAddressSpace);
        }
        let ranges = bus.prop_raw("ranges").ok_or(ResourceError::UnmappedAddress)?;
        for reg in &mut result {
            if !ranges.is_empty() {
                let mut data = ranges.as_slice();
                let mut translated = None;
                let end = reg.address.checked_add(reg.length).ok_or(ResourceError::Malformed)?;
                while !data.is_empty() {
                    let child = read_cells(&mut data, address_cells)?;
                    let base = read_cells(&mut data, parent_cells)?;
                    let length = read_cells(&mut data, size_cells)?;
                    let limit = child.checked_add(length).ok_or(ResourceError::Malformed)?;
                    let upper = base.checked_add(length).ok_or(ResourceError::Malformed)?;
                    if (address_cells == 1 && limit > 1u64 << 32)
                        || (parent_cells == 1 && upper > 1u64 << 32)
                    {
                        return Err(ResourceError::Malformed);
                    }
                    if reg.address >= child && reg.address < limit && end <= limit {
                        if translated.is_some() {
                            return Err(ResourceError::Malformed);
                        }
                        translated = Some(base + (reg.address - child));
                    }
                }
                reg.address = translated.ok_or(ResourceError::UnmappedAddress)?;
            }
            if parent_cells == 1 && (reg.address > u64::from(u32::MAX)
                || reg.address + reg.length > 1u64 << 32)
            {
                return Err(ResourceError::Malformed);
            }
        }
        address_cells = parent_cells;
    }
    Ok(result)
}

fn find_controller(node: &Node, phandle: u32) -> Result<Option<&Node>, ResourceError> {
    if phandle == 0 || phandle == u32::MAX {
        return Err(ResourceError::Malformed);
    }
    let standard = property_u32(node, "phandle")?;
    let legacy = property_u32(node, "linux,phandle")?;
    if standard.is_some() && legacy.is_some() && standard != legacy {
        return Err(ResourceError::Malformed);
    }
    let mut found = (standard.or(legacy) == Some(phandle)).then_some(node);
    for child in &node.children {
        if let Some(controller) = find_controller(child, phandle)? {
            if found.is_some() {
                return Err(ResourceError::Malformed);
            }
            found = Some(controller);
        }
    }
    Ok(found)
}

fn decode_interrupt(controller: &Node, data: &mut &[u8]) -> Result<Interrupt, ResourceError> {
    if !controller.has_prop("interrupt-controller") || controller.has_prop("interrupt-map")
        || !controller.prop_raw("compatible").is_some_and(|raw| {
            raw.split(|byte| *byte == 0).any(|name| matches!(name,
                b"arm,gic-v3" | b"arm,cortex-a15-gic" | b"arm,cortex-a9-gic" | b"arm,gic-400"))
        })
        || property_u32(controller, "#interrupt-cells")? != Some(3)
    {
        return Err(ResourceError::UnsupportedInterruptDomain);
    }
    let kind = read_cells(data, 1)?;
    let relative = read_cells(data, 1)? as u32;
    let flags = read_cells(data, 1)? as u32;
    let number = match kind {
        0 if relative < 988 => relative + 32,
        1 if relative < 16 => relative + 16,
        0 | 1 => return Err(ResourceError::Malformed),
        _ => return Err(ResourceError::UnsupportedInterruptDomain),
    };
    Ok(Interrupt { number, flags })
}

pub fn interrupts(tree: &DeviceTree, node: &Node) -> Result<Vec<Interrupt>, ResourceError> {
    let mut result = Vec::new();
    if let Some(raw) = node.prop_raw("interrupts-extended") {
        let mut data = raw.as_slice();
        if data.is_empty() {
            return Err(ResourceError::Malformed);
        }
        while !data.is_empty() {
            let handle = read_cells(&mut data, 1)? as u32;
            let controller = find_controller(&tree.root, handle)?.ok_or(ResourceError::Malformed)?;
            result.push(decode_interrupt(controller, &mut data)?);
        }
    } else if let Some(raw) = node.prop_raw("interrupts") {
        let mut parents = Vec::new();
        if !ancestors(&tree.root, node, &mut parents) || raw.is_empty() {
            return Err(ResourceError::Malformed);
        }
        let mut parent = node;
        let controller = loop {
            if let Some(handle) = property_u32(parent, "interrupt-parent")? {
                break find_controller(&tree.root, handle)?.ok_or(ResourceError::Malformed)?;
            }
            parent = parents.pop().ok_or(ResourceError::UnsupportedInterruptDomain)?;
            if parent.has_prop("#interrupt-cells") || parent.has_prop("interrupt-map") {
                break parent;
            }
        };
        let mut data = raw.as_slice();
        while !data.is_empty() {
            result.push(decode_interrupt(controller, &mut data)?);
        }
    }
    Ok(result)
}
