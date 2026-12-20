use crate::{remove, force_remove};
use alloc::vec;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use aml::{Handle, Handler, PciAddress, PhysicalMapping};
use aml::aml::{AmlError, Interpreter};
use aml::aml::namespace::AmlName;
use aml::aml::object::{Object, WrappedObject};
use core::hint::spin_loop;
use core::mem::{size_of, take};
use core::ptr::{NonNull, read_volatile, write_volatile};
use core::str::FromStr;
use crate::alloc::format;
use crate::dev_ext::AcpiContext;
use crate::pdo::AcpiPdoExt;
use kernel_api::{println, request_handler};
use kernel_api::device::{DeviceInit, DeviceObject};
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::kernel_types::aml::AmlMutexes;
use kernel_api::kernel_types::pci::{EcamSegment, PciBusResources, PciConfiguration, PciWindow, PrtEntry};
use kernel_api::pci::{PciConfig, PciConfigAddress, PciConfigWidth};
use kernel_api::kernel_types::pnp::DeviceIds;
use kernel_api::memory::{KernelMapping, PhysAddr, PhysicalMappingCache, map_physical_pages};
use kernel_api::pnp::{
    DriverStep, PnpOps, QueryId, QueryResources, ResourceSet,
    StartDevice, create_child_with_init,
};
use kernel_api::kernel_types::runtime::Stopwatch;
use kernel_api::runtime::{cycle_counter, cycle_counter_frequency_hz, yield_now};
use kernel_api::task::get_current_task_id;
use kernel_api::util::wait_duration;
use core::time::Duration;
use spin::Mutex;
#[cfg(target_arch = "x86_64")]
use kernel_api::kernel_types::port::Port;
use kernel_api::kernel_types::port::PortValue;

pub const PAGE_SIZE: usize = 4096;

#[derive(Default)]
pub struct AmlPciConfig {
    pub mcfg: Vec<EcamSegment>,
    overrides: Vec<EcamSegment>,
    functions: BTreeMap<(u16, u8, u8, u8), PciConfig>,
}

#[derive(Clone, Default)]
#[repr(C)]
pub struct KernelAmlHandler {
    mutexes: Arc<AmlMutexes>,
    pub config: Arc<Mutex<AmlPciConfig>>,
    pub mappings: Arc<Mutex<BTreeMap<usize, KernelMapping>>>,
}
pub type AmlContext = Interpreter<KernelAmlHandler>;


#[inline]
fn read_io_port<T: PortValue>(port: u16) -> T {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        Port::<T>::new(port).read()
    }
    #[cfg(not(target_arch = "x86_64"))]
    panic!("ACPI: I/O-port read is unsupported on this platform: port={port:#x}")
}

#[inline]
fn write_io_port<T: PortValue>(port: u16, value: T) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        Port::<T>::new(port).write(value);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = value;
        panic!("ACPI: I/O-port write is unsupported on this platform: port={port:#x}")
    }
}

/// Volatile read/write helper that tolerates unaligned MMIO addresses.
#[repr(C, packed)]
struct VolatileUnaligned<T>(T);

#[inline]
unsafe fn read_volatile_unaligned<T: Copy>(ptr: *const u8) -> T {
    // Cast through an align(1) wrapper so the volatile access is well-defined.
    unsafe { read_volatile(ptr as *const VolatileUnaligned<T>).0 }
}

#[inline]
unsafe fn write_volatile_unaligned<T: Copy>(ptr: *mut u8, val: T) {
    unsafe { write_volatile(ptr as *mut VolatileUnaligned<T>, VolatileUnaligned(val)) };
}

#[inline]
fn round_up(n: usize, align: usize) -> usize {
    (n + align - 1) & !(align - 1)
}

#[inline]
fn map_phys_window(
    paddr: usize,
    bytes: usize,
    cache: PhysicalMappingCache,
) -> (KernelMapping, usize) {
    let off = paddr & (PAGE_SIZE - 1);
    let base = paddr - off;
    let size = round_up(off + bytes, PAGE_SIZE);
    let mapping = map_physical_pages(PhysAddr::new(base as u64), size as u64, cache).unwrap_or_else(|e| {
        println!("[ACPI] map_phys_window failed: {:?}", e);
        panic!("map_phys_window failed");
    });

    (mapping, off)
}

#[inline]
unsafe fn mmio_read<T: Copy>(paddr: usize) -> T {
    let (mapping, off) = map_phys_window(
        paddr,
        size_of::<T>(),
        PhysicalMappingCache::Uncached,
    );
    let ptr = (mapping.address().as_u64() as usize + off) as *const u8;
    let v = unsafe { read_volatile_unaligned::<T>(ptr) };
    v
}

#[inline]
unsafe fn mmio_write<T: Copy>(paddr: usize, val: T) {
    let (mapping, off) = map_phys_window(
        paddr,
        size_of::<T>(),
        PhysicalMappingCache::Uncached,
    );
    let ptr = (mapping.address().as_u64() as usize + off) as *mut u8;
    unsafe { write_volatile_unaligned::<T>(ptr, val) };
}

impl KernelAmlHandler {
    fn pci_access(&self, address: PciAddress, offset: u16, width: PciConfigWidth, write: Option<u32>) -> Result<u32, KernelError> {
        let key = (address.segment(), address.bus(), address.device(), address.function());
        let mut cache = self.config.lock();
        if !cache.functions.contains_key(&key) {
            let physical = cache.overrides.iter().chain(&cache.mcfg)
                .find(|entry| entry.seg == key.0 && entry.contains_bus(key.1))
                .map(|entry| entry.config_space_phys_addr(key.1, key.2, key.3, 0));
            cache.functions.insert(key, PciConfig::new(PciConfigAddress::new(key.0, key.1, key.2, key.3, 0), physical)?);
        }
        let config = &cache.functions[&key];
        match write {
            Some(value) => config.write(offset, width, value).map(|()| value),
            None => config.read(offset, width),
        }
    }
}

impl Handler for KernelAmlHandler {
    unsafe fn map_physical_region<T>(&self, physical_address: usize, size: usize) -> PhysicalMapping<Self, T> {
        let (mapping, offset) =
            map_phys_window(physical_address, size, PhysicalMappingCache::Cached);
        let mapped_length = mapping.size() as usize;
        let virtual_start = mapping.address().as_u64() as usize + offset;
        self.mappings.lock().insert(virtual_start, mapping);
        PhysicalMapping {
            physical_start: physical_address,
            virtual_start: NonNull::new(virtual_start as *mut T).unwrap(),
            region_length: size,
            mapped_length,
            handler: self.clone(),
        }
    }

    fn unmap_physical_region<T>(region: &PhysicalMapping<Self, T>) {
        region
            .handler
            .mappings
            .lock()
            .remove(&(region.virtual_start.as_ptr() as usize));
    }

    #[inline]
    fn read_u8(&self, address: usize) -> u8 {
        unsafe { mmio_read::<u8>(address) }
    }
    #[inline]
    fn read_u16(&self, address: usize) -> u16 {
        unsafe { mmio_read::<u16>(address) }
    }
    #[inline]
    fn read_u32(&self, address: usize) -> u32 {
        unsafe { mmio_read::<u32>(address) }
    }
    #[inline]
    fn read_u64(&self, address: usize) -> u64 {
        unsafe { mmio_read::<u64>(address) }
    }

    #[inline]
    fn write_u8(&self, address: usize, value: u8) {
        unsafe { mmio_write::<u8>(address, value) }
    }
    #[inline]
    fn write_u16(&self, address: usize, value: u16) {
        unsafe { mmio_write::<u16>(address, value) }
    }
    #[inline]
    fn write_u32(&self, address: usize, value: u32) {
        unsafe { mmio_write::<u32>(address, value) }
    }
    #[inline]
    fn write_u64(&self, address: usize, value: u64) {
        unsafe { mmio_write::<u64>(address, value) }
    }

    #[inline]
    fn read_io_u8(&self, port: u16) -> u8 {
        read_io_port(port)
    }
    #[inline]
    fn read_io_u16(&self, port: u16) -> u16 {
        read_io_port(port)
    }
    #[inline]
    fn read_io_u32(&self, port: u16) -> u32 {
        read_io_port(port)
    }

    #[inline]
    fn write_io_u8(&self, port: u16, value: u8) {
        write_io_port(port, value);
    }
    #[inline]
    fn write_io_u16(&self, port: u16, value: u16) {
        write_io_port(port, value);
    }
    #[inline]
    fn write_io_u32(&self, port: u16, value: u32) {
        write_io_port(port, value);
    }

    fn read_pci_u32(&self, address: PciAddress, off: u16) -> u32 {
        self.pci_access(address, off, PciConfigWidth::Dword, None).unwrap_or(u32::MAX)
    }

    fn read_pci_u16(&self, address: PciAddress, off: u16) -> u16 {
        self.pci_access(address, off, PciConfigWidth::Word, None).unwrap_or(u32::MAX) as u16
    }

    fn read_pci_u8(&self, address: PciAddress, off: u16) -> u8 {
        self.pci_access(address, off, PciConfigWidth::Byte, None).unwrap_or(u32::MAX) as u8
    }

    fn write_pci_u32(&self, address: PciAddress, off: u16, val: u32) {
        self.pci_access(address, off, PciConfigWidth::Dword, Some(val)).expect("ACPI PCI configuration write failed");
    }

    fn write_pci_u16(&self, address: PciAddress, off: u16, val: u16) {
        self.pci_access(address, off, PciConfigWidth::Word, Some(u32::from(val))).expect("ACPI PCI configuration write failed");
    }

    fn write_pci_u8(&self, address: PciAddress, off: u16, val: u8) {
        self.pci_access(address, off, PciConfigWidth::Byte, Some(u32::from(val))).expect("ACPI PCI configuration write failed");
    }

    fn nanos_since_boot(&self) -> u64 {
        let duration = Stopwatch::duration_from_cycles(
            cycle_counter(), cycle_counter_frequency_hz(),
        );
        duration.as_nanos().min(u64::MAX as u128) as u64
    }
    fn stall(&self, microseconds: u64) {
        let start = self.nanos_since_boot();
        let wait = microseconds.saturating_mul(1000);
        while self.nanos_since_boot().wrapping_sub(start) < wait { spin_loop(); }
    }
    fn sleep(&self, milliseconds: u64) {
        wait_duration(Duration::from_millis(milliseconds));
    }
    fn create_mutex(&self) -> Handle {
        self.mutexes.create()
    }
    fn acquire(&self, handle: Handle, timeout: u16) -> Result<(), AmlError> {
        self.mutexes.acquire(handle, timeout, get_current_task_id(), || self.nanos_since_boot(), yield_now)
    }
    fn release(&self, handle: Handle) {
        self.mutexes.release(handle, get_current_task_id());
    }
}

fn sta_present(ctx: &mut AmlContext, dev: &AmlName) -> bool {
    let path = match AmlName::from_str(&(dev.as_string() + "._STA")) {
        Ok(p) => p,
        Err(_) => return true,
    };
    let val = match ctx.evaluate(path, vec![]) {
        Ok(value) => match &*value {
            Object::Integer(x) => *x as u32,
            _ => 0x0F,
        },
        _ => 0x0F,
    };
    (val & 0x1) != 0
}

pub fn read_ids(ctx: &mut AmlContext, dev: &AmlName) -> (Option<String>, Vec<String>) {

    fn read_obj(ctx: &mut AmlContext, p: &AmlName) -> Option<WrappedObject> {
        ctx.evaluate(p.clone(), vec![]).ok()
    }

    let mut hid: Option<String> = None;
    if let Ok(hid_path) = AmlName::from_str(&(dev.as_string() + "._HID"))
        && let Some(v) = read_obj(ctx, &hid_path)
    {
        match &*v {
            Object::String(s) => hid = Some(format!("ACPI\\{}", s)),
            Object::Integer(i) => hid = Some(format!("ACPI\\{}", pnp_id_from_u32(*i as u32))),
            _ => {}
        }
    }

    let mut cids: Vec<String> = Vec::new();
    if let Ok(cid_path) = AmlName::from_str(&(dev.as_string() + "._CID"))
        && let Some(v) = read_obj(ctx, &cid_path)
    {
        match &*v {
            Object::String(s) => cids.push(format!("ACPI\\{}", s)),
            Object::Integer(i) => cids.push(format!("ACPI\\{}", pnp_id_from_u32(*i as u32))),
            Object::Package(pk) => {
                for it in pk.iter() {
                    match &**it {
                        Object::String(s) => cids.push(format!("ACPI\\{}", s)),
                        Object::Integer(i) => {
                            cids.push(format!("ACPI\\{}", pnp_id_from_u32(*i as u32)))
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(h) = &hid {
        cids.retain(|x| x != h);
    }
    cids.sort_unstable();
    cids.dedup();
    (hid, cids)
}

const BUS_HIDS: &[&str] = &["ACPI\\PNP0A03", "ACPI\\PNP0A08"];

fn read_uid(ctx: &mut AmlContext, dev: &AmlName) -> Option<String> {
    let path = AmlName::from_str(&(dev.as_string() + "._UID")).ok()?;
    let value = ctx.evaluate(path, vec![]).ok()?;
    match &*value {
        Object::String(s) => Some(s.to_string()),
        Object::Integer(i) => Some(format!("{}", i)),
        _ => None,
    }
}

pub async fn create_pnp_bus_from_acpi(
    context: &AcpiContext,
    parent_dev_node: &Arc<DeviceObject>,
    dev_name: AmlName,
) -> Result<bool, KernelError> {
    let mut ctx = context.interpreter.write();
    if !sta_present(&mut ctx, &dev_name) {
        return Ok(false);
    }

    let (hid_opt, mut cids) = read_ids(&mut ctx, &dev_name);
    let Some(hid_raw) = hid_opt else {
        return Ok(false);
    };
    let hid = hid_raw.to_ascii_uppercase();

    let mut hardware_ids = Vec::new();
    hardware_ids.push(hid.clone());

    for cid in cids.iter_mut() {
        *cid = cid.to_ascii_uppercase();
    }
    if !BUS_HIDS.contains(&hid.as_str()) && !cids.iter().any(|c| BUS_HIDS.contains(&c.as_str())) {
        return Ok(false);
    }

    let device_ids = DeviceIds {
        hardware: hardware_ids,
        compatible: cids,
    };

    let short_name = dev_name
        .as_string()
        .rsplit_once('.')
        .map_or_else(|| dev_name.as_string(), |(_, n)| n.to_string());

    let instance_path = if let Some(uid) = read_uid(&mut ctx, &dev_name) {
        alloc::format!("{}#{}", dev_name.as_string(), uid)
    } else {
        dev_name.as_string()
    };

    drop(ctx);
    create_child_with_init(
        parent_dev_node,
        short_name,
        instance_path,
        device_ids,
        None,
        async {
            let mut ctx = context.interpreter.write();
            let mut vt = PnpOps::new();
            vt.remove = Some(remove);
            vt.force_remove = Some(force_remove);
            vt.query_resources = Some(acpi_pdo_query_resources);
            vt.query_id = Some(acpi_pdo_query_id);
            vt.start_device = Some(acpi_pdo_start);

            let mut init = DeviceInit::with_pnp(Some(vt));
            let seg = u16::try_from(read_int_method(&mut ctx, &dev_name, "_SEG").unwrap_or(0))
                .map_err(|_| error(DriverErrorKind::InvalidParameter))?;
            let bbn = u8::try_from(read_int_method(&mut ctx, &dev_name, "_BBN").unwrap_or(0))
                .map_err(|_| error(DriverErrorKind::InvalidParameter))?;
            let (windows, range) = bridge_windows(&mut ctx, &dev_name)
                .ok_or_else(|| error(DriverErrorKind::InvalidParameter).with_context("invalid ACPI PCI bridge resources"))?;
            let (start_bus, end_bus) = range.unwrap_or((bbn, 255));
            let mut segments = Vec::new();
            let cba = read_int_method(&mut ctx, &dev_name, "_CBA");
            if let Some(base) = cba {
                segments.push(EcamSegment::new(base, seg, start_bus, end_bus));
            } else {
                for entry in &context.config.lock().mcfg {
                    if entry.seg == seg && entry.end_bus >= start_bus && entry.start_bus <= end_bus {
                        segments.push(EcamSegment::new(entry.base, seg, start_bus.max(entry.start_bus), end_bus.min(entry.end_bus)));
                    }
                }
            }
            segments.sort_unstable_by_key(|entry| entry.start_bus);
            if start_bus > end_bus || segments.windows(2).any(|pair| pair[0].end_bus >= pair[1].start_bus)
                || segments.iter().any(|entry| entry.start_bus > entry.end_bus || entry.base & 0xfff != 0
                    || entry.base.checked_add((u64::from(entry.end_bus) + 1) << 20).is_none())
            {
                return Err(error(DriverErrorKind::InvalidParameter));
            }
            if cba.is_some() {
                let mut config = context.config.lock();
                let segment = segments[0];
                if config.overrides.iter().any(|entry| entry.seg == seg && entry.start_bus <= end_bus
                    && start_bus <= entry.end_bus && *entry != segment)
                {
                    return Err(error(DriverErrorKind::InvalidParameter));
                }
                if !config.overrides.contains(&segment) {
                    config.functions.retain(|&(group, bus, _, _), _| {
                        group != seg || !segment.contains_bus(bus)
                    });
                    config.overrides.push(segment);
                }
            }
            let configuration = if segments.is_empty() {
                PciConfiguration::Platform { segment: seg, start_bus, end_bus }
            } else {
                PciConfiguration::Ecam(segments)
            };
            init.set_dev_ext_from(AcpiPdoExt {
                resources: PciBusResources { configuration, routes: evaluate_prt(&mut ctx, &dev_name), windows },
            });
            Ok(init)
        },
    ).await?;

    Ok(true)
}

pub fn pnp_id_from_u32(id: u32) -> String {
    let x = id.swap_bytes();

    let mut s = String::with_capacity(7);
    let a = ((x >> 26) & 0x1F) as u8;
    let b = ((x >> 21) & 0x1F) as u8;
    let c = ((x >> 16) & 0x1F) as u8;
    s.push((0x40 + a) as char);
    s.push((0x40 + b) as char);
    s.push((0x40 + c) as char);

    for shift in [12, 8, 4, 0] {
        let nib = ((x >> shift) & 0xF) as usize;
        s.push("0123456789ABCDEF".as_bytes()[nib] as char);
    }
    s
}

#[inline]
fn read_int_method(ctx: &mut AmlContext, dev: &AmlName, suffix: &str) -> Option<u64> {
    let p = AmlName::from_str(&(dev.as_string() + "." + suffix)).ok()?;
    let value = ctx.evaluate(p, vec![]).ok()?;
    match &*value {
        Object::Integer(n) => Some(*n),
        _ => None,
    }
}

struct CrsDescriptor<'a> {
    large: bool,
    kind: u8,
    body: &'a [u8],
}

struct CrsDescriptors<'a>(&'a [u8]);

impl<'a> Iterator for CrsDescriptors<'a> {
    type Item = Result<CrsDescriptor<'a>, ()>;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = take(&mut self.0);
        let first = *bytes.first()?;
        let large = first & 0x80 != 0;
        let (header, length, kind) = if large {
            let Some(length) = bytes.get(1..3) else { return Some(Err(())); };
            (3, u16::from_le_bytes([length[0], length[1]]) as usize, first & 0x7f)
        } else {
            (1, (first & 7) as usize, (first >> 3) & 0x0f)
        };
        let Some(body) = bytes.get(header..header + length) else { return Some(Err(())); };
        if !large && kind == 0x0f {
            return if length == 1 { None } else { Some(Err(())) };
        }
        self.0 = &bytes[header + length..];
        Some(Ok(CrsDescriptor { large, kind, body }))
    }
}

fn irqs_from_crs(ctx: &mut AmlContext, link: &AmlName) -> Option<Vec<u32>> {
    let crs_path = AmlName::from_str(&(link.as_string() + "._CRS")).ok()?;
    let crs_val = ctx.evaluate(crs_path, vec![]).ok()?;

    let Object::Buffer(buf) = &*crs_val else {
        return None;
    };

    let mut irqs = Vec::new();
    for descriptor in CrsDescriptors(buf.as_slice()) {
        let CrsDescriptor { large, kind, body } = descriptor.ok()?;
        match (large, kind) {
            (true, 0x09) => {
                let count = *body.get(1)? as usize;
                for bytes in body.get(2..2 + count * 4)?.chunks_exact(4) {
                    irqs.push(u32::from_le_bytes(bytes.try_into().ok()?));
                }
            }
            (false, 0x04) => {
                let bytes = body.get(..2)?;
                let mask = u16::from_le_bytes([bytes[0], bytes[1]]);
                for bit in 0..16 {
                    if mask & (1 << bit) != 0 { irqs.push(bit); }
                }
            }
            _ => {}
        }
    }

    Some(irqs)
}

/// Evaluate the _PRT method for a PCI host bridge and return routing entries.
/// Hardwired GSIs (Source == 0) are used directly; link devices are resolved via their _CRS.
pub fn evaluate_prt(ctx: &mut AmlContext, dev: &AmlName) -> Vec<PrtEntry> {
    let mut out = Vec::new();

    let prt_path = match AmlName::from_str(&(dev.as_string() + "._PRT")) {
        Ok(p) => p,
        Err(_) => return out,
    };

    let Ok(val) = ctx.evaluate(prt_path, vec![]) else { return out; };

    let Object::Package(entries) = &*val else {
        return out;
    };

    for entry in entries {
        let Object::Package(fields) = &**entry else {
            continue;
        };
        if fields.len() < 4 {
            continue;
        }

        // Field 0: Address - device in high word, 0xFFFF in low word
        let address = match &*fields[0] {
            Object::Integer(n) => *n,
            _ => continue,
        };
        if address >> 16 >= 32 { continue; }
        let device = (address >> 16) as u8;

        // Field 1: Pin (0=INTA, 1=INTB, 2=INTC, 3=INTD)
        let pin = match &*fields[1] {
            Object::Integer(n) if *n < 4 => *n as u8,
            _ => continue,
        };

        let source_index = match &*fields[3] {
            Object::Integer(n) => *n as usize,
            _ => continue,
        };

        // Field 2: Source - 0/"" means hardwired GSI, otherwise link device name
        let source = fields[2].clone().unwrap_reference();
        let gsi = match &*source {
            Object::Integer(0) => u16::try_from(source_index).ok(),
            Object::String(s) if s.is_empty() => u16::try_from(source_index).ok(),
            source => {
                let link = match source {
                    Object::NamePath { name, scope } => ctx.namespace.lock().search(name, scope).ok(),
                    Object::String(path) => AmlName::from_str(path).ok()
                        .and_then(|name| ctx.namespace.lock().search(&name, dev).ok()),
                    _ => None,
                };
                link.and_then(|(name, _)| irqs_from_crs(ctx, &name))
                    .and_then(|irqs| u16::try_from(*irqs.get(source_index)?).ok())
            }
        };

        if let Some(gsi) = gsi {
            out.push(PrtEntry { device, pin, gsi });
        }
    }

    out
}

fn address_resource(typ: u8, body: &[u8]) -> Option<(u8, u8, u64, u64, u64)> {
    let width = match typ { 0x08 => 2, 0x07 => 4, 0x0A => 8, _ => return None };
    let fields = body.get(3..3 + width * 5)?;
    let mut values = [0u64; 5];
    for (value, bytes) in values.iter_mut().zip(fields.chunks_exact(width)) {
        let mut padded = [0u8; 8];
        padded[..width].copy_from_slice(bytes);
        *value = u64::from_le_bytes(padded);
    }
    let [_, minimum, maximum, translation, length] = values;
    let start = minimum.checked_add(translation)?;
    let end = if length == 0 { maximum.checked_add(translation)? } else { start.checked_add(length - 1)? };
    if end < start { return None; }
    Some((body[0], body[1], start, end, length))
}

fn bridge_windows(ctx: &mut AmlContext, dev: &AmlName) -> Option<(Vec<PciWindow>, Option<(u8, u8)>)> {
    let crs_path = AmlName::from_str(&(dev.as_string() + "._CRS")).ok()?;
    let Ok(val) = ctx.evaluate(crs_path, vec![]) else { return Some((Vec::new(), None)); };
    let Object::Buffer(buf) = &*val else { return None; };
    let mut out = Vec::new();
    let mut range = None;
    for descriptor in CrsDescriptors(buf.as_slice()) {
        let CrsDescriptor { large, kind, body } = descriptor.ok()?;
        match (large, kind) {
            (true, 0x06) => {
                let flags = u32::from(body.first()? & 1);
                let start = u64::from(u32::from_le_bytes(body.get(1..5)?.try_into().ok()?));
                let length = u64::from(u32::from_le_bytes(body.get(5..9)?.try_into().ok()?));
                out.push(PciWindow::Memory { start, length, flags });
            }
            (true, 0x07 | 0x08 | 0x0A) => {
                let (resource, general, start, end, length) = address_resource(kind, body)?;
                let flags = u32::from(general & 2);
                match resource {
                    0 => out.push(PciWindow::Memory { start, length, flags }),
                    1 => out.push(PciWindow::Port { start, length, flags }),
                    2 => {
                        let buses = (u8::try_from(start).ok()?, u8::try_from(end).ok()?);
                        if range.is_some_and(|previous| previous != buses) { return None; }
                        range = Some(buses);
                    }
                    _ => {}
                }
            }
            (true, 0x09) => {
                let flags = *body.first()?;
                let count = usize::from(*body.get(1)?);
                let level = flags & 2 == 0;
                let sharable = flags & 8 != 0;
                for bytes in body.get(2..2 + count * 4)?.chunks_exact(4) {
                    let vector = u32::from_le_bytes(bytes.try_into().ok()?);
                    out.push(PciWindow::Interrupt { vector, level, sharable });
                }
            }
            (false, 0x04) => {
                let mask = u16::from_le_bytes(body.get(..2)?.try_into().ok()?);
                let info = body.get(2).copied().unwrap_or(1);
                let level = info & 1 == 0;
                let sharable = info & 16 != 0;
                for vector in 0..16 {
                    if mask & (1 << vector) != 0 {
                        out.push(PciWindow::Interrupt { vector, level, sharable });
                    }
                }
            }
            (false, 0x08) => {
                let flags = u32::from(body.first()? & 1);
                let start = u64::from(u16::from_le_bytes(body.get(1..3)?.try_into().ok()?));
                let length = u64::from(*body.get(6)?);
                out.push(PciWindow::Port { start, length, flags });
            }
            _ => {}
        }
    }
    Some((out, range))
}

#[request_handler]
pub async fn acpi_pdo_query_resources(
    dev: &Arc<DeviceObject>,
    req: &mut QueryResources,
) -> Result<DriverStep, KernelError> {
    let pext = dev.try_devext::<AcpiPdoExt>().map_err(|_| error(DriverErrorKind::DeviceNotReady))?;

    req.resources = ResourceSet::PciBus(pext.resources.clone());
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn acpi_pdo_query_id(
    dev: &Arc<DeviceObject>,
    req: &mut QueryId,
) -> Result<DriverStep, KernelError> {
    kernel_api::pnp::query_stored_device_id(dev, req)
}

#[request_handler]
pub async fn acpi_pdo_start(
    _dev: &Arc<DeviceObject>,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    Ok(DriverStep::Complete)
}
