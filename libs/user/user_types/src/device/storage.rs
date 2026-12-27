pub const IOCTL_DRIVE_IDENTIFY: u32 = 0xB000_0004;
pub const IOCTL_MOUNTMGR_UNMOUNT: u32 = 0x4D4D_0002;
pub const IOCTL_MOUNTMGR_QUERY: u32 = 0x4D4D_0003;
pub const IOCTL_MOUNTMGR_RESYNC: u32 = 0x4D4D_0004;
pub const IOCTL_MOUNTMGR_LIST_FS: u32 = 0x4D4D_0005;

device_record!(DriveIdentify {
    logical_block_size: u32,
    physical_block_size: u32,
    total_logical_blocks: u64,
    total_bytes_low: u64,
    total_bytes_high: u64,
});
