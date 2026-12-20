#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OmError {
    InvalidPath,
    NotFound,
    AlreadyExists,
    NotDirectory,
    IsDirectory,
    IsSymlink,
    LoopDetected,
    Unsupported,
    OutOfMemory,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectTag {
    Directory,
    Symlink,
    Generic,

    Program,
    Thread,
    Queue,
    CompletionQueue,
    File,
    Module,
    Device,
    IoBufferBacking,
    ExecutorDomain,
    MemorySection,
    MappingTarget,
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
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserObjectBasicInfo {
    pub object_type: u32,
    pub reserved: u32,
    pub granted_interfaces: u64,
    pub supported_interfaces: u64,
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
    pub reserved: u32,
}
