use alloc::sync::Arc;
use crate::device::{DeviceObject, Protocol, ProtocolHandle, ProtocolId};
use crate::error::KernelError;
use crate::irq::{IrqHandle, IrqHandler, IrqHandlerDescriptor, MsiRequest};
use crate::pci::{Bar, MsixInfo, PciConfigWidth};

checked_protocol!(PciProtocol, PciProtocolVTable, 0x10000000000000000000000000000006, {
    get_bar(index: u8) -> Option<Bar>,
    get_config_space_phys() -> Option<(u64, u64)>,
    read_config(offset: u16, width: PciConfigWidth) -> u32,
    write_config(offset: u16, width: PciConfigWidth, value: u32) -> (),
    get_gsi() -> Option<u16>,
    get_interrupt_line() -> Option<u8>,
    get_msix() -> Option<MsixInfo>,
    setup_msix_raw(request: MsiRequest, handler: &IrqHandlerDescriptor, ctx: usize) -> IrqHandle,
});

impl ProtocolHandle<PciProtocol> {
    pub fn setup_msix(
        &self,
        request: MsiRequest,
        handler: IrqHandler,
        ctx: usize,
    ) -> Result<IrqHandle, KernelError> {
        let _dispatch = self.acquire()?;
        let context = Arc::clone(&self.provider);
        (self.vtable.setup_msix_raw)(&context, request, &handler.descriptor(), ctx)
    }
}
