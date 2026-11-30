use crate::machine::MachineInfo;
use crate::memory::device_mmu::{DeviceMmuDiscoveryResult, DeviceMmuSystem};
use crate::memory::dma::map_persistent_mmio;
use crate::platform::DeviceMmuPlatform;
use kernel_types::irq::{MsiBindingRequest, MsiMessage};
use super::smmu::{SmmuV3, discover};
use super::super::platform::Aarch64Platform;

impl DeviceMmuPlatform for Aarch64Platform {
    type Backend = SmmuV3;

    fn discover_device_mmu(
        machine: &MachineInfo,
    ) -> DeviceMmuDiscoveryResult<Option<DeviceMmuSystem>> {
        discover(machine)
    }
}
pub(crate) fn prepare_msi_message(
    request: &MsiBindingRequest,
    message: MsiMessage,
) -> Option<MsiMessage> {
    let Some(device) = request.device else {
        return Some(message);
    };

    let address = map_persistent_mmio(device, message.address).ok()?;

    Some(MsiMessage { address, ..message })
}
