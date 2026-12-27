use crate::io::UserPathDescriptor;
use bitflags::bitflags;

pub const MAX_GROUPS: usize = 64;

bitflags! {
    #[repr(transparent)]
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct Privileges: u32 {
        const LAUNCH = 1 << 0;
        const DELEGATE = 1 << 1;
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DeviceGrant {
    pub interface: u32,
    pub reserved: u32,
    pub rights: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SecurityContextCreate {
    pub image: UserPathDescriptor,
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
