use bitflags::bitflags;

pub type UserHandle = u64;
pub const MAX_OBJECT_NAME: usize = 128;
pub const MAX_EXPORT_NAME: usize = 4096;
pub const MAX_DIRECTORY_DEPTH: usize = 32;
pub const PRINCIPAL_EVERYONE: u32 = 0;
pub const PRINCIPAL_PROCESS: u32 = 1;
pub const PRINCIPAL_IDENTITY: u32 = 2;
pub const PRINCIPAL_GROUP: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UserPrincipal {
    pub kind: u32,
    pub reserved: u32,
    pub handle: UserHandle,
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

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeviceInterfaceId {
    MonitorManager = 1,
    MountManager = 2,
    Disk = 3,
    InputManager = 4,
    NetworkAdapter = 5,
}

impl DeviceInterfaceId {
    pub const ALL: &[Self] = &[
        Self::MonitorManager,
        Self::MountManager,
        Self::Disk,
        Self::InputManager,
        Self::NetworkAdapter,
    ];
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
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserObjectBasicInfo {
    pub object_type: u32,
    pub reserved: u32,
    pub granted_rights: u64,
    pub supported_rights: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserModuleInfo {
    pub image_base: u64,
    pub image_size: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserProgramInfo {
    pub pid: u64,
    pub image_base: u64,
    pub managed_threads: u64,
    pub loaded_modules: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserQueueInfo {
    pub queued_messages: u64,
    pub closed: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserIoBufferBackingInfo {
    pub length: u64,
    pub access: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserDeviceInfo {
    pub generation: u64,
    pub protocol_generation: u64,
    pub dispatch_tickets: u32,
    pub started: u32,
    pub removed: u32,
    pub interface_id: u32,
}
