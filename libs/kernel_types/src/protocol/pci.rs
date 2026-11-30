use crate::device::{DeviceObject, Protocol, ProtocolId};
use crate::error::KernelError;
use crate::irq::{IrqHandle, IrqIsrFn, MsiBindingRequest, MsiRequest};
use crate::pci::{Bar, MsixInfo};
use alloc::sync::Arc;

#[repr(C)]
pub struct PciProtocolVTable {
    pub get_bar: extern "C" fn(&Arc<DeviceObject>, u8) -> Option<Bar>,
    pub get_config_space_phys: extern "C" fn(&Arc<DeviceObject>) -> Option<(u64, u64)>,
    pub get_gsi: extern "C" fn(&Arc<DeviceObject>) -> Option<u16>,
    pub get_interrupt_line: extern "C" fn(&Arc<DeviceObject>) -> Option<u8>,
    pub get_msix: extern "C" fn(&Arc<DeviceObject>) -> Option<MsixInfo>,
    pub setup_msix_raw: extern "C" fn(
        &Arc<DeviceObject>,
        MsiRequest,
        &crate::irq::IrqHandlerDescriptor,
        usize,
    ) -> Result<IrqHandle, KernelError>,
}

impl PciProtocolVTable {
    pub fn setup_msix(
        &self,
        dev: &Arc<DeviceObject>,
        request: MsiRequest,
        handler: crate::irq::IrqHandler,
        ctx: usize,
    ) -> Result<IrqHandle, KernelError> {
        (self.setup_msix_raw)(dev, request, &handler.descriptor(), ctx)
    }
}

pub enum PciProtocol {}
unsafe impl Protocol for PciProtocol {
    const ID: ProtocolId = ProtocolId(0x10000000000000000000000000000006);
    type VTable = PciProtocolVTable;
}
