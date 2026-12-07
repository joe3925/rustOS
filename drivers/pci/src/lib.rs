#![no_std]
#![no_main]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]
use alloc::sync::Arc;
use alloc::vec::Vec;
use dev_ext::{
    DevExt, McfgSegment, PciPdoExt, PrtEntry, ecam_bus_base_from_segment,
    hwids_for, instance_path_for, map_ecam_bus, map_ecam_segment_range,
    name_for, parse_ecam_segments_from_blob, parse_prt_from_blob, platform_config_access_available,
    scan_platform_bus, scan_ecam_bus_mapped,
};
use kernel_api::{println, request_handler};
use kernel_api::device::{
    DevNode, DeviceInit, DeviceObject, DriverObject, publish_stack_protocol, register_protocol,
};
use kernel_api::dma::register_pci_pdo;
use kernel_api::error::{DriverErrorKind, ErrorKind, KernelError, ResultErrorContext, error};
use kernel_api::kernel_types::dma::{
    DMA_PCI_IDENTITY_FLAG_BUS_MASTER_CAPABLE, DMA_PCI_IDENTITY_FLAG_BUS_MASTER_ENABLED,
    DmaPciDeviceIdentity,
};
use kernel_api::kernel_types::pci::{Bar, MsixInfo};
use kernel_api::kernel_types::pnp::{DeviceIds, RemovalCause, RemovalError};
use kernel_api::lifecycle_handler;
use kernel_api::kernel_types::protocol::pci::{PciProtocol, PciProtocolVTable};
use kernel_api::memory::KernelMapping;
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, PnpOp, PnpOps, QueryDeviceRelations, QueryId, QueryIdType,
    QueryResources, ResourceSet, StartDevice, create_child_with_init,
};
use kernel_api::pnp::pnp::send_next_lower;
use kernel_api::runtime::{TaskOutcome, spawn_blocking_owned};
use msix::pci_setup_msix;
use spin::Once;
#[cfg(not(test))]
use core::panic::PanicInfo;
#[cfg(not(test))]
use kernel_api::util::panic_common;

extern crate alloc;

mod dev_ext;
mod msix;

static MOD_NAME: &str = option_env!("CARGO_PKG_NAME").unwrap_or(module_path!());

extern "C" fn pci_proto_get_bar(dev: &Arc<DeviceObject>, index: u8) -> Result<Option<Bar>, KernelError> {
    let ext = dev.try_devext::<PciPdoExt>().map_err(|_| error(DriverErrorKind::DeviceNotReady))?;
    Ok(ext.bars.get(index as usize).copied())
}

extern "C" fn pci_proto_get_config_space_phys(dev: &Arc<DeviceObject>) -> Result<Option<(u64, u64)>, KernelError> {
    let ext = dev.try_devext::<PciPdoExt>().map_err(|_| error(DriverErrorKind::DeviceNotReady))?;
    Ok((ext.cfg_phys != 0).then_some((ext.cfg_phys, 4096)))
}

extern "C" fn pci_proto_get_gsi(dev: &Arc<DeviceObject>) -> Result<Option<u16>, KernelError> {
    let ext = dev.try_devext::<PciPdoExt>().map_err(|_| error(DriverErrorKind::DeviceNotReady))?;
    Ok(ext.irq_gsi)
}

extern "C" fn pci_proto_get_interrupt_line(dev: &Arc<DeviceObject>) -> Result<Option<u8>, KernelError> {
    let ext = dev.try_devext::<PciPdoExt>().map_err(|_| error(DriverErrorKind::DeviceNotReady))?;
    Ok(if ext.irq_line == 0 || ext.irq_line == 0xFF {
        None
    } else {
        Some(ext.irq_line)
    })
}

extern "C" fn pci_proto_get_msix(dev: &Arc<DeviceObject>) -> Result<Option<MsixInfo>, KernelError> {
    let ext = dev.try_devext::<PciPdoExt>().map_err(|_| error(DriverErrorKind::DeviceNotReady))?;
    Ok(ext.msix)
}

static PCI_PROTO_VTABLE: PciProtocolVTable = PciProtocolVTable::new(
    pci_proto_get_bar,
    pci_proto_get_config_space_phys,
    pci_proto_get_gsi,
    pci_proto_get_interrupt_line,
    pci_proto_get_msix,
    pci_setup_msix,
);

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(
    driver: &Arc<DriverObject>,
) -> Result<(), KernelError> {
    driver.set_device_add(bus_driver_device_add);
    Ok(())
}

pub extern "C" fn bus_driver_device_add(
    _driver: &Arc<DriverObject>,
    dev_init: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    let mut vt = PnpOps::new();
    vt.remove = Some(remove);
    vt.force_remove = Some(force_remove);
    vt.start_device.set(pci_bus_pnp_start);
    vt.query_device_relations.set(pci_bus_pnp_query_devrels);
    dev_init.pnp_ops = Some(vt);

    dev_init.set_dev_ext_from(DevExt {
        segments: Once::new(),
        prt: Once::new(),
    });

    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn pci_bus_pnp_start(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    let mut query_handle = QueryResources {
        resources: ResourceSet::default(),
    };

    match send_next_lower(Arc::clone(device), &mut query_handle).await {
        Ok(_) => {
            let blob = match query_handle.resources {
                ResourceSet::Encoded(blob) => blob,
                _ => Vec::new(),
            };
            let segs = parse_ecam_segments_from_blob(&blob);

            if segs.is_empty() {
                println!("[PCI] no ECAM block found in parent resources");
                return Ok(DriverStep::Continue);
            }

            let prt_entries = parse_prt_from_blob(&blob);

            if let Ok(ext) = device.try_devext::<DevExt>() {
                ext.segments.call_once(|| segs);
                if !prt_entries.is_empty() {
                    ext.prt.call_once(|| prt_entries);
                }
            } else {
                return Ok(DriverStep::Continue);
            }
        }
        Err(error) if error.kind() == ErrorKind::Driver(DriverErrorKind::NoSuchDevice) => {}
        Err(error) => {
            return Err(error.with_context("querying parent resources for PCI ECAM data"));
        }
    }

    Ok(DriverStep::Continue)
}

#[request_handler]
pub async fn pci_bus_pnp_query_devrels(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    let relation = req.relation;
    if relation == DeviceRelationType::BusRelations {
        enumerate_bus(&device)
            .await
            .with_context(|| "enumerating the PCI bus")?;
        return Ok(DriverStep::Continue);
    }

    Ok(DriverStep::Continue)
}

fn resolve_gsi(p: &mut PciPdoExt, prt: &[PrtEntry]) {
    if p.irq_pin == 0 {
        return;
    }
    let prt_pin = p.irq_pin - 1;
    if let Some(entry) = prt.iter().find(|e| e.device == p.dev && e.pin == prt_pin) {
        p.irq_gsi = Some(entry.gsi);
    }
}

struct BusWork {
    seg: McfgSegment,
    bus: u8,
    first_bus: u8,
    mapping: Arc<KernelMapping>,
}

pub async fn enumerate_bus(device: &Arc<DeviceObject>) -> Result<(), KernelError> {
    let devnode = match device.devnode() {
        Some(dn) => dn,
        None => {
            println!("[PCI] PDO missing DevNode");
            return Err(error(DriverErrorKind::NoSuchDevice));
        }
    };

    let (segments, prt_vec) = match device.try_devext::<DevExt>() {
        Ok(g) => (
            g.segments.get().cloned(),
            g.prt.get().cloned().unwrap_or_default(),
        ),
        Err(_) => {
            println!("[PCI] missing DevExt");
            return Err(error(DriverErrorKind::NoSuchDevice));
        }
    };

    let prt_arc: Arc<[PrtEntry]> = Arc::from(prt_vec);

    if segments.is_none() {
        if !platform_config_access_available() {
            println!("[PCI] no ECAM segments and no platform PCI config access");
            return Err(error(DriverErrorKind::NotImplemented));
        }

        println!("[PCI] No ECAM segments; scanning through platform PCI config access.");
        for bus in 0u8..=255 {
            for mut function in scan_platform_bus(bus) {
                resolve_gsi(&mut function, prt_arc.as_ref());
                make_pdo_for_function(device, &function)?;
            }
        }
        return Ok(());
    }

    let mut work: Vec<BusWork> = Vec::new();

    for seg in segments.unwrap() {
        match map_ecam_segment_range(&seg) {
            Ok(map) => {
                let mapping = Arc::new(map);
                for bus in seg.start_bus..=seg.end_bus {
                    work.push(BusWork { seg, bus, first_bus: seg.start_bus, mapping: mapping.clone() });
                }
            }
            Err(e) => {
                println!(
                    "[PCI] segment {} bulk ECAM map failed ({:?}); falling back to per-bus maps",
                    seg.seg, e
                );
                for bus in seg.start_bus..=seg.end_bus {
                    match map_ecam_bus(&seg, bus) {
                        Ok(mapping) => {
                            work.push(BusWork { seg, bus, first_bus: bus, mapping: Arc::new(mapping) });
                        }
                        Err(be) => {
                            println!(
                                "[PCI] failed to map segment {} bus {}: {:?}",
                                seg.seg, bus, be
                            );
                        }
                    }
                }
            }
        }
    }

    let mut joins = Vec::new();
    for w in work {
        let prt_copy = prt_arc.clone();

        joins.push(spawn_blocking_owned(device, move || {
            let bus_base = ecam_bus_base_from_segment(&w.mapping, w.first_bus, w.bus);
            let mut devices = unsafe { scan_ecam_bus_mapped(&w.seg, w.bus, bus_base) };

            if !prt_copy.is_empty() {
                for p in devices.iter_mut() {
                    resolve_gsi(p, prt_copy.as_ref());
                }
            }

            devices
        }).map_err(error)?);
    }
    for join in joins {
        let TaskOutcome::Completed(devices) = join.await else {
            continue;
        };
        for p in devices {
            make_pdo_for_function(device, &p)?;
        }
    }

    Ok(())
}

fn make_pdo_for_function(parent: &Arc<DeviceObject>, p: &PciPdoExt) -> Result<(), KernelError> {
    let (hardware, compatible, class_tag) = hwids_for(p);
    let ids = DeviceIds {
        hardware,
        compatible,
    };

    let mut vt = PnpOps::new();
    vt.remove = Some(remove);
    vt.force_remove = Some(force_remove);
    vt.query_id.set(pci_pdo_query_id);

    vt.start_device.set(pci_pdo_start);
    vt.query_device_relations.set(pci_pdo_query_devrels);

    let mut child_init = DeviceInit::with_pnp(Some(vt));
    child_init.set_dev_ext_from(*p);

    let name = name_for(p);
    let instance_path = instance_path_for(p);

    let (_child_dn, child_pdo) = create_child_with_init(
        parent,
        name,
        instance_path,
        ids,
        Some(class_tag),
        child_init,
    )?;

    let mut flags = DMA_PCI_IDENTITY_FLAG_BUS_MASTER_CAPABLE;
    if (p.command & (1 << 2)) != 0 {
        flags |= DMA_PCI_IDENTITY_FLAG_BUS_MASTER_ENABLED;
    }

    let result = register_pci_pdo(
        &child_pdo,
        DmaPciDeviceIdentity {
            segment: p.seg,
            bus: p.bus,
            device: p.dev,
            function: p.func,
            requester_id: ((p.bus as u16) << 8) | ((p.dev as u16) << 3) | p.func as u16,
            flags,
            command: p.command,
            reserved: 0,
            config_space_phys: p.cfg_phys,
        },
    );
    if let Err(error) = result {
        panic!(
            "[PCI] DMA manager registration failed for {}:{}:{}.{}: {:?}",
            p.seg, p.bus, p.dev, p.func, error
        );
    }
    Ok(())
}

#[request_handler]
pub async fn pci_pdo_query_id(
    dev: &Arc<DeviceObject>,
    _op: PnpOp,
    req: &mut QueryId,
) -> Result<DriverStep, KernelError> {
    kernel_api::pnp::query_stored_device_id(dev, req)
}

#[request_handler]
pub async fn pci_pdo_start(
    _dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    let dn = _dev
        .devnode()
        .ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;
    register_protocol::<PciProtocol>(_dev, &PCI_PROTO_VTABLE)
        .map_err(error)
        .with_context(|| "registering the PCI protocol on the PDO")?;
    publish_stack_protocol::<PciProtocol>(&dn)
        .map_err(error)
        .with_context(|| "publishing the PCI protocol on the device stack")?;
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn pci_pdo_query_devrels(
    _dev: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &mut QueryDeviceRelations,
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
