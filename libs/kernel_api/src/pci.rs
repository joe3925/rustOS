use crate::error::{DriverErrorKind, KernelError, error, error_with_message};
use crate::memory::{PhysAddr, base_page_size, map_mmio_region};
use core::ptr::{read_volatile, write_volatile};
use kernel_sys::{kernel_pci_read_config, kernel_pci_write_config};
use kernel_types::mmio::MmioRegion;
pub use kernel_types::pci::{EcamSegment, PciConfigAddress, PciConfigWidth};

pub struct PciConfig {
    address: PciConfigAddress,
    ecam: Option<MmioRegion>,
}

impl PciConfig {
    pub fn new(address: PciConfigAddress, physical: Option<u64>) -> Result<Self, KernelError> {
        if address.device >= 32 || address.function >= 8 {
            return Err(error(DriverErrorKind::InvalidParameter));
        }
        let ecam = if let Some(physical) = physical {
            let size = base_page_size().max(4096);
            if physical & 4095 != 0 || physical.checked_add(4096).is_none() {
                return Err(error(DriverErrorKind::InvalidParameter));
            }
            let offset = physical % size;
            let mapping = map_mmio_region(PhysAddr::new(physical - offset), size)
                .map_err(|err| error_with_message(DriverErrorKind::InsufficientResources,
                    format_args!("PCI ECAM mapping at {physical:#x} failed: {err:?}")))?;
            Some(MmioRegion::new(mapping, offset, 4096)
                .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?)
        } else {
            None
        };
        Ok(Self { address, ecam })
    }

    pub fn read(&self, offset: u16, width: PciConfigWidth) -> Result<u32, KernelError> {
        let address = PciConfigAddress { offset, ..self.address };
        if let Some(region) = &self.ecam {
            let offset = u64::from(offset);
            let invalid = || error(DriverErrorKind::InvalidParameter);
            return Ok(unsafe {
                match width {
                    PciConfigWidth::Byte => u32::from(read_volatile(region.register::<u8>(offset).ok_or_else(invalid)?.as_ptr())),
                    PciConfigWidth::Word => u32::from(read_volatile(region.register::<u16>(offset).ok_or_else(invalid)?.as_ptr())),
                    PciConfigWidth::Dword => read_volatile(region.register::<u32>(offset).ok_or_else(invalid)?.as_ptr()),
                }
            });
        }
        let mut value = 0;
        unsafe { kernel_pci_read_config(address, width, &mut value) }.then_some(value)
            .ok_or_else(|| error_with_message(DriverErrorKind::DeviceError,
                format_args!("PCI {width:?} read failed at {address:?}")))
    }

    pub fn write(&self, offset: u16, width: PciConfigWidth, value: u32) -> Result<(), KernelError> {
        let address = PciConfigAddress { offset, ..self.address };
        if let Some(region) = &self.ecam {
            let offset = u64::from(offset);
            let invalid = || error(DriverErrorKind::InvalidParameter);
            unsafe {
                match width {
                    PciConfigWidth::Byte => write_volatile(region.register::<u8>(offset).ok_or_else(invalid)?.as_ptr(),
                        u8::try_from(value).map_err(|_| invalid())?),
                    PciConfigWidth::Word => write_volatile(region.register::<u16>(offset).ok_or_else(invalid)?.as_ptr(),
                        u16::try_from(value).map_err(|_| invalid())?),
                    PciConfigWidth::Dword => write_volatile(region.register::<u32>(offset).ok_or_else(invalid)?.as_ptr(), value),
                }
            }
            return Ok(());
        }
        unsafe { kernel_pci_write_config(address, width, value) }.then_some(())
            .ok_or_else(|| error_with_message(DriverErrorKind::DeviceError,
                format_args!("PCI {width:?} write failed at {address:?}")))
    }
}
