use crate::memory::paging::layout::base_page_size;
use crate::memory::paging::mmio::map_physical_pages;
use crate::platform::{
    ActivePlatform, PciConfigPlatform, current_is_in_interrupt, interrupts_enabled, wait_duration,
};
use crate::scheduling::scheduler::SCHEDULER;
use crate::util::{TOTAL_TIME, boot_info};
use acpi::aml::AmlError;
use acpi::{AcpiTables, Handle, Handler, PciAddress, PhysicalMapping};
use alloc::collections::btree_map::BTreeMap;
use alloc::sync::Arc;
use core::hint::spin_loop;
use core::mem::{align_of, size_of};
use core::ptr::NonNull;
use core::time::Duration;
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
    mutexes: Arc<Mutex<BTreeMap<Handle, AmlMutex>>>,
}
impl ACPIImpl {
    pub fn new() -> Self {
        ACPIImpl {
            mappings: Arc::new(Mutex::new(BTreeMap::new())),
            mutexes: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
}

struct AmlMutex {
    owner: Option<u64>,
    depth: u32,
}

fn aml_task_id() -> u64 {
    assert!(
        interrupts_enabled() && !current_is_in_interrupt(),
        "AML execution requires a preemptible task context"
    );
    SCHEDULER
        .get()
        .and_then(|scheduler| scheduler.get_local_current_task())
        .expect("AML execution requires an active task")
        .task_id()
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
        wait_duration(Duration::from_micros(microseconds));
    }
    fn sleep(&self, milliseconds: u64) {
        let _ = aml_task_id();
        wait_duration(Duration::from_millis(milliseconds));
    }
    fn create_mutex(&self) -> Handle {
        let mut mutexes = self.mutexes.lock();
        let handle = Handle(
            u32::try_from(mutexes.len())
                .ok()
                .and_then(|id| id.checked_add(1))
                .expect("AML mutex handles exhausted"),
        );
        mutexes.insert(
            handle,
            AmlMutex {
                owner: None,
                depth: 0,
            },
        );
        handle
    }
    fn acquire(&self, handle: Handle, timeout: u16) -> Result<(), AmlError> {
        let task_id = aml_task_id();
        let mut start = None;
        loop {
            {
                let mut mutexes = self.mutexes.lock();
                let mutex = mutexes.get_mut(&handle).expect("invalid AML mutex handle");
                if mutex.owner.is_none_or(|owner| owner == task_id) {
                    mutex.depth = mutex
                        .depth
                        .checked_add(1)
                        .expect("AML mutex reentry limit exceeded");
                    mutex.owner = Some(task_id);
                    return Ok(());
                }
            }
            if timeout == 0 {
                return Err(AmlError::MutexAcquireTimeout);
            }
            if timeout != u16::MAX {
                let now = self.nanos_since_boot();
                let start = *start.get_or_insert(now);
                if now.saturating_sub(start) >= u64::from(timeout) * 1_000_000 {
                    return Err(AmlError::MutexAcquireTimeout);
                }
            }
            spin_loop();
        }
    }
    fn release(&self, handle: Handle) {
        let task_id = aml_task_id();
        let mut mutexes = self.mutexes.lock();
        let mutex = mutexes.get_mut(&handle).expect("invalid AML mutex handle");
        assert_eq!(
            mutex.owner,
            Some(task_id),
            "AML mutex release by a task that does not own it"
        );
        mutex.depth -= 1;
        if mutex.depth == 0 {
            mutex.owner = None;
        }
    }
}
