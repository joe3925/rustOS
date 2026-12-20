use alloc::vec::Vec;
use kernel_macros::{ProtocolType, protocol};
use crate::error::KernelError;
use crate::irq::{IrqHandle, IrqHandlerDescriptor, MsiTarget};
use crate::pci::{Bar, MsixInfo, PciConfigWidth};

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, ProtocolType)]
pub enum PciInterruptMode {
    Msix,
    Msi,
    Wired,
}

#[repr(C)]
#[derive(Clone, Copy, ProtocolType)]
pub struct PciVector {
    pub target: MsiTarget,
    pub handler: IrqHandlerDescriptor,
    pub context: usize,
}

#[protocol]
pub trait PciProtocol {
    fn get_bar(&self, index: u8) -> Result<Option<Bar>, KernelError>;
    fn get_config_space_phys(&self) -> Result<Option<(u64, u64)>, KernelError>;
    fn read_config(&self, offset: u16, width: PciConfigWidth) -> Result<u32, KernelError>;
    fn write_config(&self, offset: u16, width: PciConfigWidth, value: u32) -> Result<(), KernelError>;
    fn get_gsi(&self) -> Result<Option<u16>, KernelError>;
    fn get_interrupt_line(&self) -> Result<Option<u8>, KernelError>;
    fn get_msix(&self) -> Result<Option<MsixInfo>, KernelError>;
    fn allocate_interrupts_raw(
        &self,
        minimum: u16,
        vectors: &[PciVector],
        wired: Option<PciVector>,
    ) -> Result<(PciInterruptMode, Vec<IrqHandle>), KernelError>;
    fn release_interrupts(&self, first: IrqHandle) -> Result<(), KernelError>;
}
