use super::{ProtocolType, Schema, protocol};
use crate::error::KernelError;
use crate::memory::PhysicalMappingCache;
use alloc::vec::Vec;
use user_types::device::display::{ImageDesc, ModeTiming};

pub const DISPLAY_CLASS: &str = "DisplayOutput";
pub const BOOT_DISPLAY: &str = "PLATFORM\\BOOTFB\\0";

#[derive(Clone, Copy)]
pub struct BootFramebufferInfo {
    pub physical: u64,
    pub image: ImageDesc,
    pub cache: PhysicalMappingCache,
}

unsafe impl ProtocolType for ModeTiming {
    const SCHEMA: Schema = Schema::of::<Self>()
        .name("timing-v1")
        .number(ModeTiming::SIZE as u128);
}

#[repr(C)]
#[derive(Clone, Debug, ProtocolType)]
pub struct DisplayInfo {
    pub flags: u32,
    pub generation: u64,
    pub current: u32,
    pub layers: u32,
    pub modes: Vec<ModeTiming>,
}

unsafe impl ProtocolType for ImageDesc {
    const SCHEMA: Schema = Schema::of::<Self>()
        .name("image-v1")
        .number(ImageDesc::SIZE as u128);
}

#[repr(C)]
#[derive(Clone, Copy, ProtocolType)]
pub struct Allocation {
    pub id: u64,
    pub image: ImageDesc,
}

#[protocol]
pub trait GraphicsMemoryProtocol {
    fn allocate(&self, request: &[u8]) -> Result<Allocation, KernelError>;
    fn capture(&self, cursor: bool) -> Result<u64, KernelError>;
}

#[protocol]
pub trait DisplayAdapterProtocol {
    fn snapshot(&self) -> Result<DisplayInfo, KernelError>;
    fn commit(&self, state: &[u8]) -> Result<(), KernelError>;
    fn present(&self, pid: u64, update: &[u8]) -> Result<(), KernelError>;
    fn update_cursor(&self, pid: u64, update: &[u8]) -> Result<(), KernelError>;
}
