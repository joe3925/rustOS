use acpi::AcpiTables;
use alloc::sync::Arc;
use alloc::vec::Vec;
use crate::drivers::ACPI::{ACPIImpl, AcpiFirmware};
use crate::memory::device_mmu::DeviceMmuSystem;
use crate::platform::{discover_cpu_topology, discover_interrupt_info_from_acpi};
use crate::util::boot_info;
use kernel_types::fdt::FdtHeader;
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
        let cpu_topology = discover_cpu_topology(&firmware)
            .unwrap_or_else(|error| panic!("CPU topology discovery failed: {:?}", error));
        let interrupt_info = firmware
            .acpi_tables()
            .and_then(|tables| discover_interrupt_info_from_acpi(tables.as_ref()));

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
}

unsafe impl Send for FirmwareResources {}
unsafe impl Sync for FirmwareResources {}

impl FirmwareResources {
    fn discover() -> Self {
        let acpi = AcpiFirmware::from_boot_info().map(|firmware| firmware.into_tables());
        let fdt = boot_info()
            .fdt_header
            .into_option()
            .map(|ptr| ptr.cast::<FdtHeader>() as *const FdtHeader);

        Self { acpi, fdt }
    }

    pub fn acpi_tables(&self) -> Option<Arc<AcpiTables<ACPIImpl>>> {
        self.acpi.clone()
    }

    pub fn fdt_header(&self) -> Option<*const FdtHeader> {
        self.fdt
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
