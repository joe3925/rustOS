use crate::object::UserHandle;

pub type RequestId = u64;
pub const MAX_IOCTL_INPUT: u64 = 65536;
pub const MAX_QUEUE_CAPACITY: usize = 1 << 20;
pub const IO_BATCH_DESCRIPTOR: u64 = 0xffff_ffff_ffff_ffff;
pub const IO_BATCH_INDIRECT: u64 = 1;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserBufferAccess {
    Read = 0,
    ReadWrite = 1,
}

impl UserBufferAccess {
    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Read),
            1 => Some(Self::ReadWrite),
            _ => None,
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoOpcode {
    FileOpen = 1,
    FileRead = 2,
    FileWrite = 3,
    FileDelete = 4,
    ListDir = 5,
    ChangeDirectory = 6,
    MqWait = 7,
    ObjectDestroy = 8,
    MessageSendAwait = 9,
    ModuleLoad = 10,
    MessageSend = 11,
    Launch = 12,
    ThreadWait = 13,
    CreateDir = 14,
    RemoveDir = 15,
    FileRename = 16,
    FileFlush = 17,
    FileSetLen = 18,
    FileAppend = 19,
    FileMetadata = 21,
    FileZeroRange = 22,
    TimerWait = 66,
    ProcessWait = 67,
    Ioctl = 68,
    DebugNop = 69,
}

impl IoOpcode {
    #[inline]
    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::FileOpen),
            2 => Some(Self::FileRead),
            3 => Some(Self::FileWrite),
            4 => Some(Self::FileDelete),
            5 => Some(Self::ListDir),
            6 => Some(Self::ChangeDirectory),
            7 => Some(Self::MqWait),
            8 => Some(Self::ObjectDestroy),
            9 => Some(Self::MessageSendAwait),
            10 => Some(Self::ModuleLoad),
            11 => Some(Self::MessageSend),
            12 => Some(Self::Launch),
            13 => Some(Self::ThreadWait),
            14 => Some(Self::CreateDir),
            15 => Some(Self::RemoveDir),
            16 => Some(Self::FileRename),
            17 => Some(Self::FileFlush),
            18 => Some(Self::FileSetLen),
            19 => Some(Self::FileAppend),
            21 => Some(Self::FileMetadata),
            22 => Some(Self::FileZeroRange),
            66 => Some(Self::TimerWait),
            67 => Some(Self::ProcessWait),
            68 => Some(Self::Ioctl),
            69 => Some(Self::DebugNop),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserIoOp {
    pub opcode: u32,
    pub flags: u32,
    pub target_handle: UserHandle,
    pub user_token: u64,
    pub buffer: u64,
    pub length: u64,
    pub offset: u64,
    pub extra0: u64,
    pub extra1: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserIoBatch {
    pub base: u64,
    pub count: u64,
    pub stride: u64,
    pub flags: u64,
    pub request_ids: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserPathDescriptor {
    pub address: u64,
    pub length: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserIoCompletion {
    pub request_id: RequestId,
    pub user_token: u64,
    pub opcode: u32,
    pub reserved: u32,
    pub status: u64,
    pub result: u64,
    pub extra: u64,
}
