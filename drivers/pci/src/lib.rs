#![no_std]
#![no_main]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]
use alloc::sync::Arc;
use alloc::vec::Vec;
use dev_ext::{
    DevExt, PciPdoExt, ecam_bus_base_from_segment,
    hwids_for, instance_path_for, map_ecam_bus, map_ecam_segment_range,
    name_for,
    scan_platform_bus, scan_ecam_bus_mapped,
};
use kernel_api::{println, request_handler};
use kernel_api::device::{DeviceInit, DeviceObject, DriverObject, Protocol, publish_stack_protocol};
use kernel_api::dma::{open_device_handle, register_pci_pdo};
use kernel_api::kernel_types::irq::IrqHandle;
use kernel_api::error::{DriverErrorKind, ErrorKind, KernelError, ResultErrorContext, error};
use kernel_api::kernel_types::dma::{
    DMA_PCI_IDENTITY_FLAG_BUS_MASTER_CAPABLE, DMA_PCI_IDENTITY_FLAG_BUS_MASTER_ENABLED,
    DmaPciDeviceIdentity,
};
use kernel_api::kernel_types::pci::{Bar, BarKind, EcamSegment, MsixInfo, PciConfiguration, PciConfigAddress, PciConfigWidth, PrtEntry};
use kernel_api::pci::{PciConfig, PciInterruptMode, PciVector};
use kernel_api::kernel_types::pnp::{DeviceIds, RemovalCause, RemovalError};
use kernel_api::lifecycle_handler;
use kernel_api::protocol::pci::{PciClient, PciProtocol};
use kernel_api::memory::KernelMapping;
use kernel_api::pnp::{
    DeviceRelationType, DriverStep, PnpOps, QueryDeviceRelations, QueryId,
    QueryResources, ResourceSet, StartDevice, create_child_with_init, get_boot_framebuffer, register_boot_display_adapter,
};
use kernel_api::pnp::pnp::send_next_lower;
use kernel_api::runtime::{TaskOutcome, spawn_blocking_owned};
use spin::Once;
#[cfg(not(test))]
use core::panic::PanicInfo;
#[cfg(not(test))]
use kernel_api::util::panic_common;

extern crate alloc;

mod dev_ext;
mod interrupts;

static MOD_NAME: &str = option_env!("CARGO_PKG_NAME").unwrap_or(module_path!());

impl PciProtocol for PciPdoExt {
    fn get_bar(&self, index: u8) -> Result<Option<Bar>, KernelError> {
        Ok(self.bars.get(index as usize).copied())
    }

    fn get_config_space_phys(&self) -> Result<Option<(u64, u64)>, KernelError> {
        Ok(self.cfg_phys.map(|physical| (physical, 4096)))
    }

    fn read_config(&self, offset: u16, width: PciConfigWidth) -> Result<u32, KernelError> {
        self.config()?.read(offset, width)
    }

    fn write_config(&self, offset: u16, width: PciConfigWidth, value: u32) -> Result<(), KernelError> {
        self.config()?.write(offset, width, value)
    }

    fn get_gsi(&self) -> Result<Option<u16>, KernelError> {
        Ok(self.irq_gsi)
    }

    fn get_interrupt_line(&self) -> Result<Option<u8>, KernelError> {
        Ok((self.irq_line != 0 && self.irq_line != 0xff).then_some(self.irq_line))
    }

    fn get_msix(&self) -> Result<Option<MsixInfo>, KernelError> {
        Ok(self.msix)
    }

    fn allocate_interrupts_raw(
        &self,
        minimum: u16,
        vectors: &[PciVector],
        wired: Option<PciVector>,
    ) -> Result<(PciInterruptMode, Vec<IrqHandle>), KernelError> {
        let mut active = self.interrupts.lock();
        if active.is_some() { return Err(error(DriverErrorKind::DeviceNotReady)); }
        let allocation = self.allocate_vectors(minimum, vectors, wired)?;
        let result = (allocation.mode, allocation.handles.clone());
        *active = Some(allocation);
        Ok(result)
    }

    fn release_interrupts(&self, first: IrqHandle) -> Result<(), KernelError> {
        self.release_vectors(Some(first), true)
    }
}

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
    vt.start_device = Some(pci_bus_pnp_start);
    vt.query_device_relations = Some(pci_bus_pnp_query_devrels);
    dev_init.pnp_ops = Some(vt);

    dev_init.set_dev_ext_from(DevExt {
        resources: Once::new(),
    });

    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn pci_bus_pnp_start(
    device: &Arc<DeviceObject>,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    let mut query_handle = QueryResources {
        resources: ResourceSet::default(),
    };

    match send_next_lower(Arc::clone(device), &mut query_handle).await {
        Ok(_) => {
            if let ResourceSet::PciBus(resources) = query_handle.resources {
                let ext = device.try_devext::<DevExt>().map_err(|_| error(DriverErrorKind::DeviceNotReady))?;
                ext.resources.call_once(|| resources);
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
    seg: EcamSegment,
    bus: u8,
    first_bus: u8,
    mapping: Arc<KernelMapping>,
}

pub async fn enumerate_bus(device: &Arc<DeviceObject>) -> Result<(), KernelError> {
    let (configuration, routes) = {
        let ext = device.try_devext::<DevExt>().map_err(|_| error(DriverErrorKind::DeviceNotReady))?;
        match ext.resources.get() {
            Some(resources) => (resources.configuration.clone(), resources.routes.clone()),
            None => (PciConfiguration::Platform { segment: 0, start_bus: 0, end_bus: 255 }, Vec::new()),
        }
    };
    let prt_arc: Arc<[PrtEntry]> = Arc::from(routes);
    let segments = match configuration {
        PciConfiguration::Ecam(segments) => segments,
        PciConfiguration::Platform { segment, start_bus, end_bus } => {
            PciConfig::new(PciConfigAddress::new(segment, start_bus, 0, 0, 0), None)?
                .read(0, PciConfigWidth::Dword)?;
            for bus in start_bus..=end_bus {
                for mut function in scan_platform_bus(segment, bus) {
                    resolve_gsi(&mut function, &prt_arc);
                    make_pdo_for_function(device, function).await?;
                }
            }
            return Ok(());
        }
    };

    let mut work: Vec<BusWork> = Vec::new();

    for seg in segments {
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
            make_pdo_for_function(device, p).await?;
        }
    }

    Ok(())
}

async fn make_pdo_for_function(parent: &Arc<DeviceObject>, p: PciPdoExt) -> Result<(), KernelError> {
    let (hardware, compatible, class_tag) = hwids_for(&p);
    let ids = DeviceIds {
        hardware,
        compatible,
    };

    let name = name_for(&p);
    let instance_path = instance_path_for(&p);
    create_child_with_init(
        parent,
        name,
        instance_path,
        ids,
        Some(class_tag),
        async {
            let mut vt = PnpOps::new();
            vt.remove = Some(remove);
            vt.force_remove = Some(force_remove);
            vt.query_id = Some(pci_pdo_query_id);

            vt.start_device = Some(pci_pdo_start);
            vt.query_device_relations = Some(pci_pdo_query_devrels);

            let mut child_init = DeviceInit::with_pnp(Some(vt));
            child_init.set_dev_ext_from(p);
            Ok(child_init)
        },
    ).await?;

    Ok(())
}

#[request_handler]
pub async fn pci_pdo_query_id(
    dev: &Arc<DeviceObject>,
    req: &mut QueryId,
) -> Result<DriverStep, KernelError> {
    kernel_api::pnp::query_stored_device_id(dev, req)
}

#[request_handler]
pub async fn pci_pdo_start(
    _dev: &Arc<DeviceObject>,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    let dn = _dev
        .devnode()
        .ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;
    let p = _dev.try_devext::<PciPdoExt>().map_err(|_| error(DriverErrorKind::DeviceNotReady))?;
    if p.class == 0x03 && let Some(info) = unsafe { get_boot_framebuffer() } {
        let base = info.physical;
        if p.bars.iter().any(|bar| matches!(bar.kind, BarKind::Mem32 | BarKind::Mem64) && bar.base != 0
            && base >= bar.base && base.checked_add(info.image.size).zip(bar.base.checked_add(bar.size))
                .is_some_and(|(end, limit)| end <= limit)) {
            unsafe { register_boot_display_adapter(&dn) };
        }
    }
    let mut flags = DMA_PCI_IDENTITY_FLAG_BUS_MASTER_CAPABLE;
    if (p.command & (1 << 2)) != 0 {
        flags |= DMA_PCI_IDENTITY_FLAG_BUS_MASTER_ENABLED;
    }

    register_pci_pdo(
        _dev,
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
    ).map_err(error).with_context(|| "registering PCI DMA identity")?;
    if p.msix.is_some() || p.msi.is_some() {
        p.dma.try_call_once(|| open_device_handle(_dev))
            .map_err(error)
            .with_context(|| "opening the PCI DMA handle for message interrupts")?;
    }
    PciClient::register_ext::<PciPdoExt>(_dev)
        .and_then(|()| PciClient::activate(_dev))
        .map_err(error)
        .with_context(|| "registering the PCI protocol on the PDO")?;
    publish_stack_protocol::<PciClient>(&dn)
        .map_err(error)
        .with_context(|| "publishing the PCI protocol on the device stack")?;
    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn pci_pdo_query_devrels(
    _dev: &Arc<DeviceObject>,
    _req: &mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    Ok(DriverStep::Complete)
}

#[lifecycle_handler]
async fn remove(device: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    if let Ok(pdo) = device.try_devext::<PciPdoExt>() {
        pdo.release_vectors(None, true).map_err(RemovalError::Incomplete)?;
    }
    Ok(())
}

#[lifecycle_handler]
async fn force_remove(device: &Arc<DeviceObject>, _cause: &RemovalCause) -> Result<(), KernelError> {
    if let Ok(pdo) = device.try_devext::<PciPdoExt>() {
        pdo.release_vectors(None, false)?;
    }
    Ok(())
}
