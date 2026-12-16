use kernel_macros::protocol;
use crate::error::KernelError;
use crate::irq::{IrqHandle, IrqHandler, IrqHandlerDescriptor, MsiRequest};
use crate::pci::{Bar, MsixInfo, PciConfigWidth};

#[protocol]
pub trait PciProtocol {
    fn get_bar(&self, index: u8) -> Result<Option<Bar>, KernelError>;
    fn get_config_space_phys(&self) -> Result<Option<(u64, u64)>, KernelError>;
    fn read_config(&self, offset: u16, width: PciConfigWidth) -> Result<u32, KernelError>;
    fn write_config(&self, offset: u16, width: PciConfigWidth, value: u32) -> Result<(), KernelError>;
    fn get_gsi(&self) -> Result<Option<u16>, KernelError>;
    fn get_interrupt_line(&self) -> Result<Option<u8>, KernelError>;
    fn get_msix(&self) -> Result<Option<MsixInfo>, KernelError>;
    fn setup_msix_raw(&self, request: MsiRequest, handler: &IrqHandlerDescriptor, ctx: usize) -> Result<IrqHandle, KernelError>;
}

impl PciClient {
    pub fn setup_msix(
        &self,
        request: MsiRequest,
        handler: IrqHandler,
        ctx: usize,
    ) -> Result<IrqHandle, KernelError> {
        self.setup_msix_raw(request, &handler.descriptor(), ctx)
    }
}
