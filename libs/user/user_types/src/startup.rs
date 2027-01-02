use crate::io::PathDescriptor;
use crate::message::QueueLayout;
use crate::object::RawHandle;

pub const PROCESS_STARTUP_VERSION: u64 = 4;
pub const STDIN: usize = 0;
pub const STDOUT: usize = 1;
pub const STDERR: usize = 2;
pub const STARTUP_INITIAL: u64 = 1;
pub const MAX_STARTUP_BYTES: usize = 1024 * 1024;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ImageIntegrity {
    pub binding: [u8; 32],
    pub checksum: [u8; 32],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessLaunch {
    pub image: PathDescriptor,
    pub security_context: RawHandle,
    pub bootstrap_queue: RawHandle,
    pub arguments: u64,
    pub arguments_length: u64,
    pub environment: u64,
    pub environment_length: u64,
    pub working_directory: PathDescriptor,
    pub stdio: [RawHandle; 3],
    pub user_id: u64,
    pub account_groups: u64,
    pub group_count: u64,
    pub deny_groups: u64,
    pub deny_count: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ProcessStartup {
    pub version: u64,
    pub flags: u64,
    pub system_queue: RawHandle,
    pub system_queue_layout: QueueLayout,
    pub bootstrap_queue: RawHandle,
    pub arguments: u64,
    pub arguments_length: u64,
    pub environment: u64,
    pub environment_length: u64,
    pub page_size: u64,
    pub heap_base: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    pub stdio: [RawHandle; 3],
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
