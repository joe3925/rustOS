use super::{ProtocolType, protocol};
use crate::error::KernelError;

pub const INPUT_SOURCE_CLASS: &str = "InputSource";

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, ProtocolType)]
pub struct InputCapabilities {
    pub keyboard: bool,
    pub pointer: bool,
    pub wheel: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, ProtocolType)]
pub struct KeyboardReport {
    pub timestamp_ns: u64,
    pub usage: u16,
    pub pressed: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, ProtocolType)]
pub struct PointerReport {
    pub timestamp_ns: u64,
    pub dx: i32,
    pub dy: i32,
    pub wheel_x: i32,
    pub wheel_y: i32,
    pub buttons: u32,
}

#[repr(C, u16)]
#[derive(Clone, Copy, Debug, ProtocolType)]
pub enum InputReport {
    Keyboard(KeyboardReport),
    Pointer(PointerReport),
    Reset(u64),
}

#[protocol]
pub trait InputSourceProtocol {
    fn capabilities(&self) -> Result<InputCapabilities, KernelError>;
    async fn read(&self, reports: &mut [InputReport]) -> Result<usize, KernelError>;
    async fn set_leds(&self, leds: u8) -> Result<(), KernelError>;
}
