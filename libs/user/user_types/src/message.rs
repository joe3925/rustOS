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
pub const NO_OVERFLOW: u32 = 1;
pub const MQ_DIRECT: u64 = 1 << 32;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct QueueConfig {
    pub slots: u32,
    pub bytes: u32,
    pub max_slots: u32,
    pub max_bytes: u32,
    pub max_pending_messages: u32,
    pub max_pending_bytes: u32,
    pub flags: u32,
}

impl QueueConfig {
    pub const fn new(slots: u32, bytes: u32) -> Self {
        Self {
            slots,
            bytes,
            max_slots: 0,
            max_bytes: 0,
            max_pending_messages: 0,
            max_pending_bytes: 0,
            flags: 0,
        }
    }

    pub fn valid(&self) -> bool {
        (MIN_QUEUE_SLOTS..=MAX_QUEUE_SLOTS).contains(&self.slots)
            && (1..=MAX_QUEUE_BYTES).contains(&self.bytes)
            && (self.max_slots == 0 || (self.slots..=MAX_QUEUE_SLOTS).contains(&self.max_slots))
            && (self.max_bytes == 0 || (self.bytes..=MAX_QUEUE_BYTES).contains(&self.max_bytes))
            && self.flags & !NO_OVERFLOW == 0
    }
}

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
