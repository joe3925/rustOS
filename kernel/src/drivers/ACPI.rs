use crate::memory::paging::layout::base_page_size;
use crate::memory::paging::mmio::map_physical_pages;
use crate::platform::{
    ActivePlatform, PciConfigPlatform, TimerPlatform,
};
use crate::scheduling::runtime::yield_now;
use crate::static_handlers::get_current_task_id;
use crate::util::{TOTAL_TIME, boot_info};
use acpi::aml::AmlError;
use acpi::{AcpiTables, Handle, Handler, PciAddress, PhysicalMapping};
use alloc::collections::btree_map::BTreeMap;
use alloc::sync::Arc;
use core::mem::{align_of, size_of};
use core::ptr::NonNull;
use core::time::Duration;
use kernel_types::aml::AmlMutexes;
use kernel_types::arch::PhysAddr;
use kernel_types::memory::{KernelMapping, PhysicalMappingCache};
use kernel_types::pci::PciConfigAddress;
use spin::Mutex;
#[cfg(target_arch = "x86_64")]
use x86_64::instructions::port::Port;

unsafe impl Send for AcpiFirmware {}
unsafe impl Sync for AcpiFirmware {}
pub struct AcpiFirmware {
    tables: Arc<AcpiTables<ACPIImpl>>,
}
impl AcpiFirmware {
    pub fn from_boot_info() -> Option<Self> {
        let handler = ACPIImpl::new();
        let rsdp = boot_info().rsdp_addr.into_option()?;
        let tables =
            unsafe { AcpiTables::from_rsdp(handler, rsdp as usize).expect("failed to parse ACPI") };
        let arc_tab = Arc::new(tables);
        Some(AcpiFirmware { tables: arc_tab })
    }

    pub fn into_tables(self) -> Arc<AcpiTables<ACPIImpl>> {
        self.tables
    }
}
unsafe impl Send for ACPIImpl {}
unsafe impl Sync for ACPIImpl {}
#[derive(Clone)]
pub struct ACPIImpl {
    mappings: Arc<Mutex<BTreeMap<usize, KernelMapping>>>,
    mutexes: Arc<AmlMutexes>,
}
impl ACPIImpl {
    pub fn new() -> Self {
        ACPIImpl {
            mappings: Arc::new(Mutex::new(BTreeMap::new())),
            mutexes: Arc::default(),
        }
    }
}

fn pci_config_address(address: PciAddress, offset: u16) -> PciConfigAddress {
    PciConfigAddress {
        segment: address.segment(),
        bus: address.bus(),
        device: address.device(),
        function: address.function(),
        offset,
    }
}

fn with_aml_memory<T, R>(address: usize, access: impl FnOnce(*mut T) -> R) -> R {
    assert!(
        address.is_multiple_of(align_of::<T>()),
        "unaligned AML system memory access is not supported"
    );
    let page_size = base_page_size();
    let offset = address as u64 % page_size;
    let base = address as u64 - offset;
    let length = offset
        .checked_add(size_of::<T>() as u64)
        .and_then(|size| size.checked_add(page_size - 1))
        .map(|size| size & !(page_size - 1))
        .expect("AML system memory address overflow");
    base.checked_add(length)
        .expect("AML system memory address overflow");
    let mapping = map_physical_pages(PhysAddr::new(base), length, PhysicalMappingCache::Uncached)
        .expect("AML system memory mapping is not available");
    access((mapping.address().as_u64() + offset) as *mut T)
}

impl Handler for ACPIImpl {
    unsafe fn map_physical_region<T>(
        &self,
        physical_address: usize,
        size: usize,
    ) -> PhysicalMapping<Self, T> {
        unsafe {
            let page_size = base_page_size();
            let offset = physical_address as u64 % page_size;
            let physical = physical_address as u64 - offset;
            let mapped_length = (size as u64 + offset + page_size - 1) & !(page_size - 1);
            let mapping = map_physical_pages(
                PhysAddr::new(physical).into(),
                mapped_length,
                PhysicalMappingCache::Cached,
            )
            .expect("Failed to map physical region for ACPI");
            let virtual_address = mapping.address().as_u64() + offset;
            self.mappings
                .lock()
                .insert(virtual_address as usize, mapping);
            PhysicalMapping {
                physical_start: physical_address,
                virtual_start: NonNull::new(virtual_address as *mut T).unwrap(),
                region_length: size,
                mapped_length: mapped_length as usize,
                handler: self.clone(),
            }
        }
    }

    fn unmap_physical_region<T>(region: &PhysicalMapping<Self, T>) {
        region
            .handler
            .mappings
            .lock()
            .remove(&(region.virtual_start.as_ptr() as usize));
    }

    fn read_u8(&self, address: usize) -> u8 {
        with_aml_memory(address, |pointer: *mut u8| unsafe {
            pointer.read_volatile()
        })
    }
    fn read_u16(&self, address: usize) -> u16 {
        with_aml_memory(address, |pointer: *mut u16| unsafe {
            pointer.read_volatile()
        })
    }
    fn read_u32(&self, address: usize) -> u32 {
        with_aml_memory(address, |pointer: *mut u32| unsafe {
            pointer.read_volatile()
        })
    }
    fn read_u64(&self, address: usize) -> u64 {
        with_aml_memory(address, |pointer: *mut u64| unsafe {
            pointer.read_volatile()
        })
    }
    fn write_u8(&self, address: usize, value: u8) {
        with_aml_memory(address, |pointer: *mut u8| unsafe {
            pointer.write_volatile(value)
        })
    }
    fn write_u16(&self, address: usize, value: u16) {
        with_aml_memory(address, |pointer: *mut u16| unsafe {
            pointer.write_volatile(value)
        })
    }
    fn write_u32(&self, address: usize, value: u32) {
        with_aml_memory(address, |pointer: *mut u32| unsafe {
            pointer.write_volatile(value)
        })
    }
    fn write_u64(&self, address: usize, value: u64) {
        with_aml_memory(address, |pointer: *mut u64| unsafe {
            pointer.write_volatile(value)
        })
    }
    fn read_io_u8(&self, port: u16) -> u8 {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            Port::new(port).read()
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = port;
            panic!("AML port I/O is not supported on this platform")
        }
    }
    fn read_io_u16(&self, port: u16) -> u16 {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            Port::new(port).read()
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = port;
            panic!("AML port I/O is not supported on this platform")
        }
    }
    fn read_io_u32(&self, port: u16) -> u32 {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            Port::new(port).read()
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = port;
            panic!("AML port I/O is not supported on this platform")
        }
    }
    fn write_io_u8(&self, port: u16, value: u8) {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            Port::new(port).write(value)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (port, value);
            panic!("AML port I/O is not supported on this platform")
        }
    }
    fn write_io_u16(&self, port: u16, value: u16) {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            Port::new(port).write(value)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (port, value);
            panic!("AML port I/O is not supported on this platform")
        }
    }
    fn write_io_u32(&self, port: u16, value: u32) {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            Port::new(port).write(value)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (port, value);
            panic!("AML port I/O is not supported on this platform")
        }
    }
    fn read_pci_u8(&self, address: PciAddress, offset: u16) -> u8 {
        <ActivePlatform as PciConfigPlatform>::read_pci_config_u8(pci_config_address(
            address, offset,
        ))
        .expect("AML PCI configuration access is not supported")
    }
    fn write_pci_u8(&self, address: PciAddress, offset: u16, value: u8) {
        assert!(
            <ActivePlatform as PciConfigPlatform>::write_pci_config_u8(
                pci_config_address(address, offset),
                value
            ),
            "AML PCI configuration access is not supported"
        );
    }
    fn read_pci_u16(&self, address: PciAddress, offset: u16) -> u16 {
        assert!(offset % 2 == 0, "unaligned AML PCI configuration access");
        <ActivePlatform as PciConfigPlatform>::read_pci_config_u16(pci_config_address(
            address, offset,
        ))
        .expect("AML PCI configuration access is not supported")
    }
    fn write_pci_u16(&self, address: PciAddress, offset: u16, value: u16) {
        assert!(offset % 2 == 0, "unaligned AML PCI configuration access");
        assert!(
            <ActivePlatform as PciConfigPlatform>::write_pci_config_u16(
                pci_config_address(address, offset),
                value
            ),
            "AML PCI configuration access is not supported"
        );
    }
    fn read_pci_u32(&self, address: PciAddress, offset: u16) -> u32 {
        assert!(offset % 4 == 0, "unaligned AML PCI configuration access");
        <ActivePlatform as PciConfigPlatform>::read_pci_config_u32(pci_config_address(
            address, offset,
        ))
        .expect("AML PCI configuration access is not supported")
    }
    fn write_pci_u32(&self, address: PciAddress, offset: u16, value: u32) {
        assert!(offset % 4 == 0, "unaligned AML PCI configuration access");
        assert!(
            <ActivePlatform as PciConfigPlatform>::write_pci_config_u32(
                pci_config_address(address, offset),
                value
            ),
            "AML PCI configuration access is not supported"
        );
    }
    fn nanos_since_boot(&self) -> u64 {
        TOTAL_TIME
            .get()
            .expect("AML timing requires an initialized clock")
            .elapsed_nanos()
    }
    fn stall(&self, microseconds: u64) {
        ActivePlatform::wait_duration(Duration::from_micros(microseconds));
    }
    fn sleep(&self, milliseconds: u64) {
        get_current_task_id().expect("AML requires a preemptible task");
        ActivePlatform::wait_duration(Duration::from_millis(milliseconds));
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
