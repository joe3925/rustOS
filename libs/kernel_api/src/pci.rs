use crate::error::{DriverErrorKind, KernelError, error, error_with_message};
use crate::memory::{PhysAddr, base_page_size, map_mmio_region};
use alloc::sync::Arc;
use alloc::vec::Vec;
use crate::device::DeviceObject;
use crate::irq::{IrqHandle, IrqHandleExt};
use crate::protocol::pci::{PciClient, PciProtocol};
pub use crate::protocol::pci::{PciInterruptMode, PciVector};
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
                    PciConfigWidth::Byte => u32::from(region.register::<u8>(offset).ok_or_else(invalid)?.read()),
                    PciConfigWidth::Word => u32::from(region.register::<u16>(offset).ok_or_else(invalid)?.read()),
                    PciConfigWidth::Dword => region.register::<u32>(offset).ok_or_else(invalid)?.read(),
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
                    PciConfigWidth::Byte => region.register::<u8>(offset).ok_or_else(invalid)?.write(u8::try_from(value).map_err(|_| invalid())?),
                    PciConfigWidth::Word => region.register::<u16>(offset).ok_or_else(invalid)?.write(u16::try_from(value).map_err(|_| invalid())?),
                    PciConfigWidth::Dword => region.register::<u32>(offset).ok_or_else(invalid)?.write(value),
                }
            }
            return Ok(());
        }
        unsafe { kernel_pci_write_config(address, width, value) }.then_some(())
            .ok_or_else(|| error_with_message(DriverErrorKind::DeviceError,
                format_args!("PCI {width:?} write failed at {address:?}")))
    }
}

pub struct PciInterrupts {
    provider: PciClient,
    mode: PciInterruptMode,
    handles: Vec<IrqHandle>,
}

impl PciInterrupts {
    pub fn allocate(
        provider: &PciClient,
        owner: &Arc<DeviceObject>,
        minimum: u16,
        vectors: &[PciVector],
        wired: Option<PciVector>,
    ) -> Result<Self, KernelError> {
        let (mode, handles) = provider.allocate_interrupts_raw(minimum, vectors, wired)?;
        let allocation = Self { provider: provider.clone(), mode, handles };
        for handle in &allocation.handles {
            handle.set_device(owner).map_err(error)?;
        }
        Ok(allocation)
    }

    pub fn mode(&self) -> PciInterruptMode {
        self.mode
    }

    pub fn handles(&self) -> &[IrqHandle] {
        &self.handles
    }
}

impl Drop for PciInterrupts {
    fn drop(&mut self) {
        if let Some(&first) = self.handles.first() {
            if self.provider.release_interrupts(first).is_err() {
                for handle in &self.handles { handle.unregister(); }
            }
        }
    }
}
