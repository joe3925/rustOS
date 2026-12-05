#![no_std]
#![allow(improper_ctypes, improper_ctypes_definitions)]
use acpi::{Handle, Handler, PciAddress, PhysicalMapping};
use acpi::aml::AmlError;
use alloc::collections::btree_map::BTreeMap;
use alloc::sync::Arc;
use core::fmt::{self, Debug, Formatter};
use core::ptr::NonNull;
use kernel_types::arch::PhysAddr;
use kernel_types::benchmark::{BenchObjectId, BenchSpanId, BenchTag};
use kernel_types::memory::{KernelMapping, PhysicalMappingCache};
use spin::Mutex;

extern crate alloc;

macro_rules! declare_imports {
    ($( $(#[$attr:meta])* fn $name:ident $(<$($lt:lifetime),*>)? (
        $($arg:ident: $ty:ty),* $(,)?
    ) -> $result:ty; )*) => {
        #[link(name = "kernel")]
        unsafe extern "C" {
            $( $(#[$attr])* pub fn $name $(<$($lt),*>)? ($($arg: $ty),*) -> $result; )*
        }
    };
}

kernel_abi::kernel_exports!(declare_imports);

#[repr(C)]
#[derive(Clone)]
pub struct KernelAcpiHandler {
    mappings: Arc<Mutex<BTreeMap<usize, KernelMapping>>>,
}

impl Default for KernelAcpiHandler {
    fn default() -> Self {
        Self { mappings: Arc::new(Mutex::new(BTreeMap::new())) }
    }
}

impl Debug for KernelAcpiHandler {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("KernelAcpiHandler").finish()
    }
}

impl Handler for KernelAcpiHandler {
    unsafe fn map_physical_region<T>(
        &self,
        physical_address: usize,
        size: usize,
    ) -> PhysicalMapping<Self, T> {
        let page_size = 4096u64;
        let offset = physical_address as u64 % page_size;
        let physical = physical_address as u64 - offset;
        let mapped_length = (size as u64 + offset + page_size - 1) & !(page_size - 1);
        let mapping = unsafe {
            map_physical_pages(
                PhysAddr::new(physical),
                mapped_length,
                PhysicalMappingCache::Cached,
            )
            .expect("failed to map io space for ACPI")
        };
        let virtual_address = mapping.address().as_u64() + offset;
        self.mappings.lock().insert(virtual_address as usize, mapping);

        PhysicalMapping {
            physical_start: physical_address,
            virtual_start: NonNull::new(virtual_address as *mut T).unwrap(),
            region_length: size,
            mapped_length: mapped_length as usize,
            handler: self.clone(),
        }
    }

    fn unmap_physical_region<T>(region: &PhysicalMapping<Self, T>) {
        region.handler.mappings.lock().remove(&(region.virtual_start.as_ptr() as usize));
    }
    fn read_u8(&self, _: usize) -> u8 {
        0
    }
    fn read_u16(&self, _: usize) -> u16 {
        0
    }
    fn read_u32(&self, _: usize) -> u32 {
        0
    }
    fn read_u64(&self, _: usize) -> u64 {
        0
    }
    fn write_u8(&self, _: usize, _: u8) {}
    fn write_u16(&self, _: usize, _: u16) {}
    fn write_u32(&self, _: usize, _: u32) {}
    fn write_u64(&self, _: usize, _: u64) {}
    fn read_io_u8(&self, _: u16) -> u8 {
        0
    }
    fn read_io_u16(&self, _: u16) -> u16 {
        0
    }
    fn read_io_u32(&self, _: u16) -> u32 {
        0
    }
    fn write_io_u8(&self, _: u16, _: u8) {}
    fn write_io_u16(&self, _: u16, _: u16) {}
    fn write_io_u32(&self, _: u16, _: u32) {}
    fn read_pci_u8(&self, _: PciAddress, _: u16) -> u8 {
        u8::MAX
    }
    fn read_pci_u16(&self, _: PciAddress, _: u16) -> u16 {
        u16::MAX
    }
    fn read_pci_u32(&self, _: PciAddress, _: u16) -> u32 {
        u32::MAX
    }
    fn write_pci_u8(&self, _: PciAddress, _: u16, _: u8) {}
    fn write_pci_u16(&self, _: PciAddress, _: u16, _: u16) {}
    fn write_pci_u32(&self, _: PciAddress, _: u16, _: u32) {}
    fn nanos_since_boot(&self) -> u64 {
        0
    }
    fn stall(&self, _: u64) {}
    fn sleep(&self, _: u64) {}
    fn create_mutex(&self) -> Handle {
        Handle(0)
    }
    fn acquire(&self, _: Handle, _: u16) -> Result<(), AmlError> {
        Ok(())
    }
    fn release(&self, _: Handle) {}
}

#[repr(C)]
#[derive(Debug)]
pub struct BenchSpanGuard {
    tag: BenchTag,
    object_id: BenchObjectId,
    span_id: BenchSpanId,
    enabled: bool,
}

impl BenchSpanGuard {
    #[inline]
    pub fn disabled(tag: BenchTag, object_id: BenchObjectId) -> Self {
        BenchSpanGuard {
            span_id: BenchSpanId(0),
            tag,
            object_id,
            enabled: false,
        }
    }

    #[inline]
    pub fn enabled(span_id: BenchSpanId, tag: BenchTag, object_id: BenchObjectId) -> Self {
        BenchSpanGuard {
            span_id,
            tag,
            object_id,
            enabled: true,
        }
    }

    #[inline]
    pub fn span_id(&self) -> BenchSpanId {
        self.span_id
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[inline]
    pub fn tag(&self) -> BenchTag {
        self.tag
    }

    #[inline]
    pub fn object_id(&self) -> BenchObjectId {
        self.object_id
    }
}

impl Drop for BenchSpanGuard {
    fn drop(&mut self) {
        if self.enabled {
            unsafe { bench_kernel_span_end(self.span_id, self.tag, self.object_id) };
        }
    }
}
