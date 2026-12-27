use crate::error::KernelError;
use alloc::vec::Vec;
use core::mem::offset_of;
use super::{ProtocolType, Schema, protocol};
use user_types::device::display::DisplayMode;

pub const DISPLAY_CLASS: &str = "DisplayOutput";
pub const BOOT_DISPLAY: &str = "PLATFORM\\BOOTFB\\0";

unsafe impl ProtocolType for DisplayMode {
    const SCHEMA: Schema = Schema::of::<Self>()
        .name(stringify!(#[repr(C)]))
        .number(7)
        .name("width").field::<u32>().number(offset_of!(Self, width) as u128)
        .name("height").field::<u32>().number(offset_of!(Self, height) as u128)
        .name("pitch").field::<u32>().number(offset_of!(Self, pitch) as u128)
        .name("bytes_per_pixel").field::<u32>().number(offset_of!(Self, bytes_per_pixel) as u128)
        .name("format").field::<u32>().number(offset_of!(Self, format) as u128)
        .name("refresh_millihertz").field::<u32>().number(offset_of!(Self, refresh_millihertz) as u128)
        .name("size").field::<u64>().number(offset_of!(Self, size) as u128);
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
