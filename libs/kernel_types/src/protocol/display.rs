use crate::error::KernelError;
use alloc::vec::Vec;
use kernel_macros::{ProtocolType, protocol};

pub const MONITOR_LINK: &str = "MonitorManager";
pub const DISPLAY_CLASS: &str = "DisplayOutput";
pub const BOOT_DISPLAY: &str = "PLATFORM\\BOOTFB\\0";
pub const IOCTL_MONITOR_LIST: u32 = 0x4d00;
pub const IOCTL_MONITOR_CONFIGURE: u32 = 0x4d01;
pub const IOCTL_MONITOR_ACQUIRE: u32 = 0x4d02;

#[repr(C)]
#[derive(Clone, Copy, Debug, ProtocolType)]
pub struct DisplayMode {
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bytes_per_pixel: u32,
    pub format: u32,
    pub refresh_millihertz: u32,
    pub size: u64,
}

#[repr(C)]
#[derive(Clone, Debug, ProtocolType)]
pub struct DisplayInfo {
    pub connected: bool,
    pub active: bool,
    pub current: u32,
    pub modes: Vec<DisplayMode>,
}

#[protocol]
pub trait DisplayClassProtocol {
    fn snapshot(&self) -> Result<DisplayInfo, KernelError>;
    fn configure(&self, mode: u32, active: bool) -> Result<(), KernelError>;
    fn acquire(&self) -> Result<u64, KernelError>;
}
