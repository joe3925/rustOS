use crate::machine::MachineInfo;
use crate::memory::device_mmu::{DeviceMmuDiscoveryResult, DeviceMmuError, DeviceMmuSystem};
use crate::memory::dma::map_persistent_mmio;
use crate::platform::DeviceMmuPlatform;
use kernel_types::irq::{MsiBindError, MsiBindingRequest, MsiMessage};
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
) -> Result<MsiMessage, MsiBindError> {
    let Some(device) = request.device else {
        return Ok(message);
    };

    let address = map_persistent_mmio(device, message.address).map_err(|error| match error {
        DeviceMmuError::NoBackingFrame => MsiBindError::NoBackingFrame,
        DeviceMmuError::IovaSpaceExhausted => MsiBindError::IovaSpaceExhausted,
        DeviceMmuError::NotMapped => MsiBindError::DoorbellNotMapped,
        DeviceMmuError::HardwareError => MsiBindError::DoorbellMappingFailed,
        DeviceMmuError::Unsupported => MsiBindError::DoorbellMappingUnsupported,
        DeviceMmuError::InvalidDevice => MsiBindError::InvalidDevice,
        DeviceMmuError::InvalidDomain => MsiBindError::InvalidDomain,
        DeviceMmuError::InvalidRange => MsiBindError::InvalidDoorbellAddress,
    })?;
    Ok(MsiMessage { address, ..message })
}
