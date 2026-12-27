pub const MIN_QUEUE_SLOTS: u32 = 4;
pub const MAX_QUEUE_SLOTS: u32 = 4096;
pub const MAX_QUEUE_BYTES: u32 = 4 * 1024 * 1024;
pub const MAX_MESSAGE_BYTES: u32 = 1024 * 1024;
pub const MAX_ATTACHMENTS: u32 = 16;
pub const MAX_CLAIM_HANDLES: usize = MAX_ATTACHMENTS as usize + 1;
pub const NOTIFY_OFFSET: u64 = 8;
pub const DESCRIPTORS_OFFSET: u64 = 16;
pub const FLAG_AWAIT_RECEIPT: u16 = 1;
pub const SYSTEM_PROCESS_EXIT: u32 = 1;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QueueLayout {
    pub consumed: u64,
    pub published: u64,
    pub descriptors: u64,
    pub payload: u64,
    pub slots: u32,
    pub bytes: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MessageSend {
    pub data: u64,
    pub handles: u64,
    pub kind: u32,
    pub length: u32,
    pub count: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Attachment {
    pub handle: u64,
    pub rights: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Descriptor {
    pub sequence: u64,
    pub sender: u64,
    pub kind: u32,
    pub offset: u32,
    pub length: u32,
    pub count: u16,
    pub flags: u16,
}
