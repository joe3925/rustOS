use crate::io::UserPathDescriptor;
use crate::message::QueueLayout;
use crate::object::UserHandle;

pub const PROCESS_STARTUP_VERSION: u64 = 4;
pub const STDIN: usize = 0;
pub const STDOUT: usize = 1;
pub const STDERR: usize = 2;
pub const STARTUP_INITIAL: u64 = 1;
pub const MAX_STARTUP_BYTES: usize = 1024 * 1024;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessLaunch {
    pub image: UserPathDescriptor,
    pub security_context: UserHandle,
    pub bootstrap_queue: UserHandle,
    pub arguments: u64,
    pub arguments_length: u64,
    pub environment: u64,
    pub environment_length: u64,
    pub working_directory: UserPathDescriptor,
    pub stdio: [UserHandle; 3],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProcessStartup {
    pub version: u64,
    pub flags: u64,
    pub system_queue: UserHandle,
    pub system_queue_layout: QueueLayout,
    pub bootstrap_queue: UserHandle,
    pub arguments: u64,
    pub arguments_length: u64,
    pub environment: u64,
    pub environment_length: u64,
    pub page_size: u64,
    pub heap_base: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    pub stdio: [UserHandle; 3],
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    Exited = 0,
    Terminated = 1,
    Fault = 2,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProcessExitStatus {
    pub code: u32,
    pub reason: ExitReason,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemInfo {
    pub page_size: u64,
    pub processor_count: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct WallTime {
    pub seconds: i64,
    pub nanoseconds: u32,
    pub reserved: u32,
}
