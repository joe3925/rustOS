use core::sync::atomic::AtomicBool;
use kernel_api::error::{DriverErrorKind, KernelError, error};
use kernel_api::irq::IrqHandle;
use kernel_api::kernel_types::port::Port;
use kernel_api::spin::Once;
use kernel_sync::locks::AsyncMutex;
#[repr(C)]
pub struct Ports {
    pub data: Port<u16>,
    pub error: Port<u8>,
    pub sector_count: Port<u8>,
    pub lba_lo: Port<u8>,
    pub lba_mid: Port<u8>,
    pub lba_hi: Port<u8>,
    pub drive_head: Port<u8>,
    pub command: Port<u8>,
    pub control: Port<u8>,
    pub alternative_command: Port<u8>,
}

impl Ports {
    pub fn new(io_base: u16, ctrl_base: u16) -> Self {
        Self {
            data: Port::new(io_base),
            error: Port::new(io_base + 1),
            sector_count: Port::new(io_base + 2),
            lba_lo: Port::new(io_base + 3),
            lba_mid: Port::new(io_base + 4),
            lba_hi: Port::new(io_base + 5),
            drive_head: Port::new(io_base + 6),
            command: Port::new(io_base + 7),
            control: Port::new(ctrl_base),
            alternative_command: Port::new(ctrl_base),
        }
    }
}

pub struct ControllerState {
    pub ports: Ports,
}

#[repr(C)]
pub struct DevExt {
    pub present: AtomicBool,
    pub enumerated: AtomicBool,
    pub channels: [Once<AsyncMutex<ControllerState>>; 2],
    pub irq_handle: Once<IrqHandle>,
}

unsafe impl Send for DevExt {}
unsafe impl Sync for DevExt {}

impl DevExt {
    pub fn new() -> Self {
        Self {
            present: AtomicBool::new(false),
            enumerated: AtomicBool::new(false),
            channels: [Once::new(), Once::new()],
            irq_handle: Once::new(),
        }
    }

    pub fn channel(
        &self,
        index: usize,
    ) -> Result<(&AsyncMutex<ControllerState>, Option<&IrqHandle>), KernelError> {
        let controller = self
            .channels
            .get(index)
            .and_then(Once::get)
            .ok_or_else(|| error(DriverErrorKind::NoSuchDevice))?;
        let irq = if index == 0 {
            self.irq_handle.get()
        } else {
            None
        };
        Ok((controller, irq))
    }
}
