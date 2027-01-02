use bitflags::bitflags;
use core::str::from_utf8;

pub type RawHandle = u64;
pub const MAX_OBJECT_NAME: usize = 128;
pub const MAX_EXPORT_NAME: usize = 4096;
pub const MAX_DIRECTORY_DEPTH: usize = 32;
pub const PRINCIPAL_EVERYONE: u32 = 0;
pub const PRINCIPAL_PROCESS: u32 = 1;
pub const PRINCIPAL_IDENTITY: u32 = 2;
pub const PRINCIPAL_IDENTITY_ID: u32 = 4;
pub const PRINCIPAL_USER: u32 = 5;
pub const PRINCIPAL_GROUP: u32 = 6;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PrincipalDescriptor {
    pub kind: u32,
    pub reserved: u32,
    pub handle: RawHandle,
}

bitflags! {
    #[repr(transparent)]
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct ObjectRights: u64 {
        const OBSERVE = 1 << 0;
        const SUBMIT = 1 << 1;
        const CONSUME = 1 << 2;
        const WAIT = 1 << 3;
        const CONFIGURE = 1 << 4;
        const ACQUIRE_MEMORY = 1 << 5;
        const DESTROY = 1 << 6;
        const MAP = 1 << 7;
        const TRANSFER = 1 << 8;
        const TRAVERSE = 1 << 9;
        const ENUMERATE = 1 << 10;
        const CREATE_CHILD = 1 << 11;
        const REMOVE_CHILD = 1 << 12;
        const LAUNCH = 1 << 13;
        const READ_DATA = 1 << 14;
        const WRITE_DATA = 1 << 15;
        const APPEND_DATA = 1 << 16;
    }
}

pub const DEVICE_RIGHTS: ObjectRights = ObjectRights::OBSERVE
    .union(ObjectRights::SUBMIT)
    .union(ObjectRights::CONSUME)
    .union(ObjectRights::CONFIGURE)
    .union(ObjectRights::ACQUIRE_MEMORY);

pub const DIRECTORY_RIGHTS: ObjectRights = ObjectRights::TRAVERSE
    .union(ObjectRights::ENUMERATE)
    .union(ObjectRights::CREATE_CHILD)
    .union(ObjectRights::REMOVE_CHILD)
    .union(ObjectRights::CONFIGURE)
    .union(ObjectRights::OBSERVE);

pub const DEVICE_INTERFACE_BYTES: usize = 64;

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeviceInterfaceId([u8; DEVICE_INTERFACE_BYTES]);

impl Default for DeviceInterfaceId {
    fn default() -> Self {
        Self([0; DEVICE_INTERFACE_BYTES])
    }
}

impl DeviceInterfaceId {
    pub fn new(name: &str) -> Option<Self> {
        if name.len() >= DEVICE_INTERFACE_BYTES || !name.contains('.') {
            return None;
        }
        for label in name.split('.') {
            if label.is_empty() || label.starts_with('-') || label.ends_with('-')
                || !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return None;
            }
        }
        let mut id = Self::default();
        id.0[..name.len()].copy_from_slice(name.as_bytes());
        Some(id)
    }

    pub fn as_str(&self) -> &str {
        from_utf8(&self.0).unwrap_or_default().trim_end_matches('\0')
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectTag {
    Directory = 0,
    Symlink = 1,
    Generic = 2,

    Program = 3,
    Thread = 4,
    Queue = 5,
    CompletionQueue = 6,
    File = 7,
    Module = 8,
    Device = 9,
    IoBufferBacking = 10,
    ExecutorDomain = 11,
    MemorySection = 12,
    MappingTarget = 13,
    SecurityContext = 14,
}

impl TryFrom<u32> for ObjectTag {
    type Error = ();

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Ok(match value {
            0 => Self::Directory,
            1 => Self::Symlink,
            2 => Self::Generic,
            3 => Self::Program,
            4 => Self::Thread,
            5 => Self::Queue,
            6 => Self::CompletionQueue,
            7 => Self::File,
            8 => Self::Module,
            9 => Self::Device,
            10 => Self::IoBufferBacking,
            11 => Self::ExecutorDomain,
            12 => Self::MemorySection,
            13 => Self::MappingTarget,
            14 => Self::SecurityContext,
            _ => return Err(()),
        })
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectInformationClass {
    Basic = 0,
    ExecutorDomain = 1,
    Module = 2,
    Program = 3,
    Queue = 4,
    IoBufferBacking = 5,
    Device = 6,
    SecurityContext = 7,
    QueueOwner = 8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ObjectBasicInfo {
    pub object_type: u32,
    pub reserved: u32,
    pub granted_rights: u64,
    pub supported_rights: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ModuleInfo {
    pub image_base: u64,
    pub image_size: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ProgramInfo {
    pub pid: u64,
    pub image_base: u64,
    pub managed_threads: u64,
    pub loaded_modules: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct QueueInfo {
    pub queued_messages: u64,
    pub closed: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct QueueOwner {
    pub pid: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IoBufferBackingInfo {
    pub length: u64,
    pub access: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct DeviceInfo {
    pub generation: u64,
    pub protocol_generation: u64,
    pub dispatch_tickets: u32,
    pub started: u32,
    pub removed: u32,
    pub reserved: u32,
    pub interface_id: DeviceInterfaceId,
}
