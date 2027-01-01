use crate::io::PathDescriptor;
use crate::object::DeviceInterfaceId;
use bitflags::bitflags;

pub const MAX_DEVICE_GRANTS: usize = 32;
pub const MAX_GROUPS: usize = 64;
pub const MAX_IMAGE_LIBRARIES: usize = 64;
pub const MAX_IMAGE_BYTES: usize = 64 * 1024 * 1024;

bitflags! {
    #[repr(transparent)]
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct Privileges: u32 {
        const LAUNCH = 1 << 0;
        const DELEGATE = 1 << 1;
        const REGISTRY_READ_SYSTEM = 1 << 2;
        const REGISTRY_WRITE_SYSTEM = 1 << 3;
        const REGISTRY_WRITE_SETTINGS = 1 << 4;
        const DRIVER_INSTALL = 1 << 5;
        const ELEVATED_REGISTRY = Self::REGISTRY_READ_SYSTEM.bits() | Self::REGISTRY_WRITE_SETTINGS.bits();
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DeviceGrant {
    pub interface_id: DeviceInterfaceId,
    pub rights: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ContextImage {
    pub name: PathDescriptor,
    pub address: u64,
    pub size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SecurityContextCreate {
    pub image: PathDescriptor,
    pub privileges: u32,
    pub device_count: u32,
    pub devices: u64,
    pub group_count: u32,
    pub reserved: u32,
    pub groups: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SecurityContextInfo {
    pub identity: u64,
    pub privileges: u32,
    pub group_count: u32,
}
