#![no_std]
#![no_main]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]
use ::aml::AcpiTables;
use ::aml::sdt::mcfg::Mcfg;
#[cfg(target_arch = "aarch64")]
use ::aml::{Handler, aml::namespace::NameSeg, sdt::{SdtHeader, fadt::Fadt}};
#[cfg(target_arch = "aarch64")]
use core::{iter::once, mem::size_of, slice::from_raw_parts};
use ::aml::aml::Interpreter;
use ::aml::aml::namespace::{AmlName, NamespaceLevelKind};
use ::aml::aml::object::{Object, WrappedObject};
use ::aml::platform::AcpiPlatform;
use alloc::vec;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use aml::{KernelAmlHandler, create_pnp_bus_from_acpi};
use core::str::FromStr;
use dev_ext::{AcpiContext, DevExt};
use kernel_api::{println, request_handler};
use kernel_api::device::{DeviceInit, DeviceObject, DriverObject};
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::kernel_types::pci::EcamSegment;
#[cfg(target_arch = "x86_64")]
use kernel_api::kernel_types::pnp::DeviceIds;
use kernel_api::kernel_types::pnp::{RemovalCause, RemovalError};
use kernel_api::lifecycle_handler;
use kernel_api::pnp::{
    DriverStep, PnpOp, PnpOps, QueryDeviceRelations, StartDevice, get_rsdp,
};
#[cfg(target_arch = "x86_64")]
use kernel_api::pnp::create_child_with_init;
use kernel_api::runtime::{TaskOutcome, cycle_counter_frequency_hz, spawn_blocking_owned};
use kernel_api::task::get_current_task_id;
use spin::RwLock;
#[cfg(not(test))]
use core::panic::PanicInfo;
#[cfg(not(test))]
use kernel_api::util::panic_common;

extern crate alloc;
mod aml;
mod dev_ext;
mod pdo;
static MOD_NAME: &str = option_env!("CARGO_PKG_NAME").unwrap_or(module_path!());

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {

    panic_common(MOD_NAME, info)
}
#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    driver.set_device_add(bus_driver_device_add);
    Ok(())
}

pub extern "C" fn bus_driver_device_add(
    _driver: &Arc<DriverObject>,
    dev_init_ptr: &mut DeviceInit,
) -> Result<DriverStep, KernelError> {
    let mut pnp_ops = PnpOps::new();
    pnp_ops.remove = Some(remove);
    pnp_ops.force_remove = Some(force_remove);
    pnp_ops.start_device.set(bus_driver_prepare_hardware);
    pnp_ops.query_device_relations.set(enumerate_bus);

    dev_init_ptr.set_dev_ext_default::<DevExt>();
    dev_init_ptr.pnp_ops = Some(pnp_ops);

    Ok(DriverStep::Complete)
}

#[request_handler]
pub async fn bus_driver_prepare_hardware(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &mut StartDevice,
) -> Result<DriverStep, KernelError> {
    let Some(rsdp) = get_rsdp() else { return Ok(DriverStep::Continue); };

    let parsed = spawn_blocking_owned(device, move || -> Result<AcpiContext, DriverErrorKind> {
        if get_current_task_id().is_none() || cycle_counter_frequency_hz() == 0 {
            println!("[ACPI] AML requires a preemptible task and a calibrated timer");
            return Err(DriverErrorKind::NotImplemented);
        }
        let handler = KernelAmlHandler::default();
        let report = |failure| {
            println!("[ACPI] Initialization failed with {:?}", failure);
            DriverErrorKind::DeviceError
        };
        let tables = unsafe { AcpiTables::from_rsdp(handler.clone(), rsdp as usize) }.map_err(report)?;
        let config = handler.config.clone();
        if let Some(table) = tables.find_table::<Mcfg>() {
            let mut cache = config.lock();
            for entry in table.get().entries() {
                let segment = EcamSegment::new(entry.base_address, entry.pci_segment_group,
                    entry.bus_number_start, entry.bus_number_end);
                if segment.start_bus > segment.end_bus || segment.base & 4095 != 0
                    || segment.base.checked_add((u64::from(segment.end_bus) + 1) << 20).is_none()
                    || cache.mcfg.iter().any(|old| old.seg == segment.seg
                        && old.start_bus <= segment.end_bus && segment.start_bus <= old.end_bus)
                {
                    return Err(DriverErrorKind::InvalidParameter);
                }
                cache.mcfg.push(segment);
            }
        }
        let platform = AcpiPlatform::new(tables, handler).map_err(report)?;
        #[cfg(target_arch = "x86_64")]
        let aml_ctx = Interpreter::new_from_platform(&platform).map_err(report)?;
        #[cfg(target_arch = "aarch64")]
        let aml_ctx = {
            let fadt = platform.tables.find_table::<Fadt>().ok_or(DriverErrorKind::InvalidParameter)?;
            let flags = fadt.flags;
            if !flags.system_is_hw_reduced_acpi() || fadt.facs_address().is_ok() {
                println!("[ACPI] AArch64 AML requires hardware-reduced ACPI without a firmware lock");
                return Err(DriverErrorKind::NotImplemented);
            }
            let dsdt = platform.tables.dsdt().map_err(report)?;
            let mut streams = Vec::new();
            for table in once(dsdt).chain(platform.tables.ssdts()) {
                let length = table.length as usize;
                if length < size_of::<SdtHeader>() || table.phys_address.checked_add(length).is_none() {
                    return Err(DriverErrorKind::InvalidParameter);
                }
                let mapping = unsafe { platform.handler.map_physical_region::<u8>(table.phys_address, length) };
                let bytes = unsafe { from_raw_parts(mapping.virtual_start.as_ptr(), length) };
                let code = bytes[size_of::<SdtHeader>()..].to_vec();
                for (offset, op) in code.windows(2).enumerate() {
                    if op != [0x5b, 0x80] {
                        continue;
                    }
                    let mut name = &code[offset + 2..];
                    if let Some(rest) = name.strip_prefix(b"\\") {
                        name = rest;
                    } else {
                        while let Some(rest) = name.strip_prefix(b"^") {
                            name = rest;
                        }
                    }
                    let (prefix, segments) = match name {
                        [0, ..] => (1, 0),
                        [0x2e, ..] => (1, 2),
                        [0x2f, count, ..] => (2, usize::from(*count)),
                        _ => (0, 1),
                    };
                    let end = prefix + 4 * segments;
                    if name.get(end) == Some(&1) && name[prefix..end].as_chunks::<4>().0
                        .iter().all(|segment| NameSeg::from_bytes(*segment).is_ok())
                    {
                        println!("[ACPI] AArch64 cannot evaluate a SystemIO operation region");
                        return Err(DriverErrorKind::NotImplemented);
                    }
                }
                streams.push(code);
            }
            let interpreter = Interpreter::new(platform.handler.clone(), dsdt.revision, platform.registers.clone(), None);
            for stream in streams {
                interpreter.load_table(&stream).map_err(|failure| {
                    println!("[ACPI] Failed to load AML table with {:?}", failure);
                    DriverErrorKind::DeviceError
                })?;
            }
            interpreter
        };
        aml_ctx.initialize_namespace();
        if let Ok(pic_path) = AmlName::from_str("\\_PIC") {
            let _ = aml_ctx.evaluate(pic_path, vec![WrappedObject::new(Object::Integer(1))]);
        }

        Ok(AcpiContext { interpreter: RwLock::new(aml_ctx), config })
    }).map_err(error)?
    .await;

    let TaskOutcome::Completed(result) = parsed else {
        return Err(error(DriverErrorKind::DeviceError));
    };
    let aml_ctx = result.map_err(error)?;

    let dev_ext: &DevExt = &device.try_devext().expect("Failed to get dev ext ACPI");
    dev_ext.ctx.call_once(|| aml_ctx);

    Ok(DriverStep::Continue)
}

#[request_handler]
pub async fn enumerate_bus(
    device: &Arc<DeviceObject>,
    _op: PnpOp,
    _req: &mut QueryDeviceRelations,
) -> Result<DriverStep, KernelError> {
    let dev_ext: &DevExt = &device.try_devext().expect("Failed to get dev ext ACPI");

    if device.devnode().is_none() {
        return Err(error(DriverErrorKind::NoSuchDevice));
    }
    let ctx = dev_ext.ctx.get().ok_or_else(|| error(DriverErrorKind::DeviceNotReady))?;
    let devices_to_report: Vec<AmlName> = {
        let mut v = Vec::new();
        let _ = ctx.interpreter
            .write()
            .namespace.lock()
            .traverse(|name, level| {
                if matches!(level.kind, NamespaceLevelKind::Device) {
                    let s = name.to_string();
                    let is_sb_child = s.starts_with("\\_SB_.") || s.starts_with("_SB_.");
                    if is_sb_child {
                        let path_after_prefix =
                            s.trim_start_matches("\\_SB_.").trim_start_matches("_SB_.");
                        if !path_after_prefix.contains('.') {
                            v.push(name.clone());
                        }
                    }
                }
                Ok(true)
            });
        v
    };

    for dev_name in devices_to_report {
        create_pnp_bus_from_acpi(ctx, device, dev_name).await?;
    }
    #[cfg(target_arch = "x86_64")]
    create_synthetic_i8042_pdo(device).await?;

    Ok(DriverStep::Complete)
}
#[cfg(target_arch = "x86_64")]
async fn create_synthetic_i8042_pdo(parent: &Arc<DeviceObject>) -> Result<(), KernelError> {
    let ids = DeviceIds {
        hardware: vec!["ACPI\\I8042".to_string()],
        compatible: vec![],
    };

    let name = "\\Device\\ACPI_I8042".to_string();
    let instance = "ACPI\\I8042\\0".to_string();

    create_child_with_init(
        parent, name, instance, ids, None,
        async {
            let child_init = DeviceInit::with_pnp(Some(PnpOps { remove: Some(remove), force_remove: Some(force_remove), ..PnpOps::new() }));
            Ok(child_init)
        },
    ).await?;
    Ok(())
}

#[lifecycle_handler]
async fn remove(_device: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    Ok(())
}

#[lifecycle_handler]
async fn force_remove(_device: &Arc<DeviceObject>, _cause: &RemovalCause) -> Result<(), KernelError> {
    Ok(())
}
