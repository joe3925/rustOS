pub const DISK_INTERFACE: &str = "leeward.storage.disk";
pub const PHYSICAL_DISK_INTERFACE: &str = "leeward.storage.physical";
pub const MOUNT_INTERFACE: &str = "leeward.storage.mount";

pub const IOCTL_DRIVE_IDENTIFY: u32 = 0xB000_0004;
pub const IOCTL_DISK_INFO: u32 = 0xB000_0005;
pub const IOCTL_DISK_READ: u32 = 0xB000_0006;
pub const IOCTL_DISK_WRITE: u32 = 0xB000_0007;
pub const IOCTL_DISK_FLUSH: u32 = 0xB000_0008;
pub const IOCTL_MOUNTMGR_UNMOUNT: u32 = 0x4D4D_0002;
pub const IOCTL_MOUNTMGR_QUERY: u32 = 0x4D4D_0003;
pub const IOCTL_MOUNTMGR_RESYNC: u32 = 0x4D4D_0004;
pub const IOCTL_MOUNTMGR_LIST_FS: u32 = 0x4D4D_0005;

pub const DISK_SOURCE: u32 = 1;
pub const DISK_READ_ONLY: u32 = 2;
pub const MAX_DISK_TRANSFER: usize = 32 * 1024;

device_record!(PhysicalDiskInfo {
    total_logical_blocks: u64,
    logical_block_size: u32,
    flags: u32,
    system_guid_low: u64,
    system_guid_high: u64,
});

device_record!(DiskTransfer {
    lba: u64,
    bytes: u32,
});

device_record!(DriveIdentify {
    logical_block_size: u32,
    physical_block_size: u32,
    total_logical_blocks: u64,
    total_bytes_low: u64,
    total_bytes_high: u64,
});
