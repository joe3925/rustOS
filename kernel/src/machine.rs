use acpi::AcpiTables;
use alloc::sync::Arc;
use alloc::vec::Vec;
use crate::drivers::ACPI::{ACPIImpl, AcpiFirmware};
use crate::platform::{ActivePlatform, MachinePlatform};
use core::mem::size_of;
use core::slice::from_raw_parts;
use crate::util::boot_info;
use kernel_types::fdt::{DeviceTree, FdtHeader};
use kernel_types::irq::PlatformCpuId;
use spin::Once;

pub(crate) static MACHINE_INFO: Once<MachineInfo> = Once::new();

pub fn machine_info() -> &'static MachineInfo {
    MACHINE_INFO.get().expect("machine information is not initialized")
}

pub struct MachineInfo {
    firmware: FirmwareResources,
    cpu_topology: MachineCpuTopology,
    interrupt_info: Option<MachineInterruptInfo>,
}

impl MachineInfo {
    pub(crate) fn discover() -> Self {
        let firmware = FirmwareResources::discover();
        let (cpu_topology, interrupt_info) = ActivePlatform::discover_machine(&firmware)
            .unwrap_or_else(|error| panic!("CPU topology discovery failed: {:?}", error));

        Self {
            firmware,
            cpu_topology,
            interrupt_info,
        }
    }

    pub fn firmware(&self) -> &FirmwareResources {
        &self.firmware
    }

    pub fn interrupt_info(&self) -> Option<&MachineInterruptInfo> {
        self.interrupt_info.as_ref()
    }

    pub fn cpu_topology(&self) -> &MachineCpuTopology {
        &self.cpu_topology
    }
}

pub struct FirmwareResources {
    acpi: Option<Arc<AcpiTables<ACPIImpl>>>,
    fdt: Option<*const FdtHeader>,
    device_tree: Once<Result<Option<DeviceTree>, CpuTopologyError>>,
}

unsafe impl Send for FirmwareResources {}
unsafe impl Sync for FirmwareResources {}

impl FirmwareResources {
    fn discover() -> Self {
        let acpi = AcpiFirmware::from_boot_info().map(|firmware| firmware.into_tables());
        let fdt = boot_info().fdt_header.into_option();

        Self { acpi, fdt, device_tree: Once::new() }
    }

    pub fn acpi_tables(&self) -> Option<Arc<AcpiTables<ACPIImpl>>> {
        self.acpi.clone()
    }

    pub fn device_tree(&self) -> Result<Option<&DeviceTree>, CpuTopologyError> {
        match self.device_tree.call_once(|| {
            let Some(header_ptr) = self.fdt else {
                return Ok(None);
            };
            if header_ptr.is_null() || !header_ptr.is_aligned() {
                return Err(CpuTopologyError { reason: "FDT header address is invalid" });
            }
            let header = unsafe { &*header_ptr };
            if header.magic() != FdtHeader::MAGIC {
                return Err(CpuTopologyError { reason: "FDT has an invalid magic value" });
            }
            let length = header.total_size() as usize;
            let structure = header.struct_offset() as usize;
            let strings = header.strings_offset() as usize;
            let reservations = u32::from_be(header.off_mem_rsvmap) as usize;
            if length < size_of::<FdtHeader>() || header_ptr.addr().checked_add(length).is_none()
                || reservations < size_of::<FdtHeader>() || !reservations.is_multiple_of(8)
                || reservations + 16 > structure || !structure.is_multiple_of(4)
                || structure + header.struct_size() as usize > strings
                || strings + header.strings_size() as usize > length
            {
                return Err(CpuTopologyError { reason: "FDT block bounds are invalid" });
            }
            let blob = unsafe { from_raw_parts(header_ptr.cast::<u8>(), length) };
            DeviceTree::load(blob).map(Some).map_err(|_| CpuTopologyError {
                reason: "FDT parsing failed",
            })
        }) {
            Ok(tree) => Ok(tree.as_ref()),
            Err(error) => Err(*error),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MachineInterruptInfo {
    pub local_interrupt_controller_address: u64,
    pub interrupt_controllers: Vec<MachineInterruptControllerInfo>,
}

#[derive(Debug, Clone, Copy)]
pub struct MachineInterruptControllerInfo {
    pub id: u8,
    pub address: u64,
    pub global_system_interrupt_base: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct MachineProcessorInfo {
    pub cpu_id: usize,
    pub platform_cpu_id: PlatformCpuId,
    pub hardware_id: u64,
    pub is_boot_processor: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsciConduit {
    Smc,
    Hvc,
}

#[derive(Debug, Clone)]
pub struct MachineCpuTopology {
    pub processors: Vec<MachineProcessorInfo>,
    pub psci_conduit: Option<PsciConduit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTopologyError {
    pub reason: &'static str,
}
