pub const MONITOR_INTERFACE: &str = "leeward.display.monitor";

pub const IOCTL_MONITOR_LIST: u32 = 0x4d00;
pub const IOCTL_MONITOR_CONFIGURE: u32 = 0x4d01;
pub const IOCTL_MONITOR_ACQUIRE: u32 = 0x4d02;

pub const MONITOR_CONNECTED: u32 = 1;
pub const MONITOR_ACTIVE: u32 = 2;
pub const FORMAT_RGB: u32 = 1;
pub const FORMAT_BGR: u32 = 2;
pub const FORMAT_U8: u32 = 3;
pub const FORMAT_CUSTOM: u32 = 1 << 31;

device_record!(MonitorRecord {
    id: u64,
    flags: u32,
    current: u32,
    mode_count: u32,
    path_len: u32,
});

device_record!(DisplayMode {
    width: u32,
    height: u32,
    pitch: u32,
    bytes_per_pixel: u32,
    format: u32,
    refresh_millihertz: u32,
    size: u64,
});

device_record!(MonitorConfigure {
    id: u64,
    mode: u32,
    active: u32,
});

device_record!(MonitorAcquire { id: u64 });
