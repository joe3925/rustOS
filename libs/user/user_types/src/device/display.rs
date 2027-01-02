pub const MONITOR_INTERFACE: &str = "leeward.display.monitor";
pub const ADAPTER_INTERFACE: &str = "leeward.display.adapter";
pub const STREAM_OWNER: u64 = 0;
pub const DISPLAY_VERSION: u32 = 1;
pub const IOCTL_MONITOR_LIST: u32 = 0x4d00;
pub const IOCTL_DISPLAY_COMMIT: u32 = 0x4401;
pub const IOCTL_DISPLAY_ALLOCATE: u32 = 0x4402;
pub const IOCTL_DISPLAY_PRESENT: u32 = 0x4403;
pub const IOCTL_DISPLAY_CURSOR: u32 = 0x4404;
pub const IOCTL_DISPLAY_CLEAR: u32 = 0x4405;
pub const IOCTL_DISPLAY_CAPTURE: u32 = 0x4406;
pub const IOCTL_DISPLAY_RAW: u32 = 0x4407;
pub const IOCTL_DISPLAY_CONNECT: u32 = 0x4408;
pub const IOCTL_DISPLAY_CAPS: u32 = 0x4409;
pub const IOCTL_DISPLAY_SIGNAL: u32 = 0x440a;
pub const IOCTL_DISPLAY_WAIT: u32 = 0x440b;
pub const PRODUCER_FENCE: u64 = 1;
pub const RELEASE_FENCE: u64 = 2;
pub const FENCE_FAILED: u32 = 1;
pub const TIMELINE_FENCES: u32 = 128;
pub const TARGET_TIME: u32 = 256;
pub const TRANSFER: u32 = 512;
pub const HEADLESS: u32 = 1024;
pub const COLOR_SRGB: u32 = 1;
pub const MONITOR_CONNECTED: u32 = 1;
pub const MONITOR_ACTIVE: u32 = 2;
pub const SOFTWARE_CLOCK: u32 = 4;
pub const CURSOR_PLANE: u32 = 8;
pub const RAW_SCANOUT: u32 = 16;
pub const WRITEBACK: u32 = 32;
pub const SOFTWARE_LAYERS: u32 = 64;
pub const FORMAT_RGB: u32 = 1;
pub const FORMAT_BGR: u32 = 2;
pub const FORMAT_U8: u32 = 3;
pub const FORMAT_CUSTOM: u32 = 1 << 31;
pub const FORMAT_ARGB: u32 = 4;
pub const TEST_ONLY: u32 = 1;
pub const DISABLE: u32 = 2;
pub const CURSOR_ENABLED: u32 = 1;
pub const CURSOR_SHAPE: u32 = 2;
pub const MAX_DAMAGE: usize = 512;
pub const MAX_SLOTS: u32 = 8;
pub const MAX_LAYERS: u32 = 4;
pub const FIFO: u32 = 0;
pub const MAILBOX: u32 = 1;
pub const IMMEDIATE: u32 = 2;
pub const REFLECT_X: u32 = 4;
pub const REFLECT_Y: u32 = 8;
pub const BILINEAR: u32 = 16;

device_record!(MonitorRecord {
    version: u32,
    id: u64,
    generation: u64,
    flags: u32,
    current: u32,
    mode_count: u32,
    path_len: u32,
    layers: u32,
});

device_record!(ModeTiming {
    width: u32,
    height: u32,
    refresh_numerator: u32,
    refresh_denominator: u32,
    pixel_clock_hz: u64,
    htotal: u32,
    vtotal: u32,
    flags: u32,
});

impl ModeTiming {
    pub fn refresh_millihertz(self) -> u32 {
        (u64::from(self.refresh_numerator) * 1000 / u64::from(self.refresh_denominator.max(1)))
            .min(u64::from(u32::MAX)) as u32
    }
}

device_record!(ImageDesc {
    width: u32,
    height: u32,
    pitch: u32,
    bytes_per_pixel: u32,
    format: u32,
    size: u64,
    modifier: u64,
    offset: u64,
    color_space: u32,
});

impl ImageDesc {
    pub fn allocation_bytes(self, slots: u32) -> Option<usize> {
        if !self.valid() || !(1..=MAX_SLOTS).contains(&slots) {
            return None;
        }
        let bytes = usize::try_from(self.size)
            .ok()?
            .checked_mul(slots as usize)?;
        (bytes <= 512 * 1024 * 1024).then_some(bytes)
    }

    pub fn linear(width: u32, height: u32) -> Option<Self> {
        if width == 0 || height == 0 {
            return None;
        }
        let pitch = width.checked_mul(4)?.checked_add(63)? & !63;
        let size = u64::from(pitch) * u64::from(height);
        (size <= 128 * 1024 * 1024).then_some(Self {
            width,
            height,
            pitch,
            bytes_per_pixel: 4,
            format: FORMAT_BGR,
            size,
            color_space: COLOR_SRGB,
            ..Self::default()
        })
    }

    pub fn channels(self) -> [u8; 3] {
        match self.format {
            FORMAT_U8 => [0, 255, 255],
            FORMAT_BGR | FORMAT_ARGB => [2, 1, 0],
            format if format & FORMAT_CUSTOM != 0 => {
                let [blue, green, red, _] = format.to_le_bytes();
                [red, green, blue]
            }
            _ => [0, 1, 2],
        }
    }

    pub fn valid(self) -> bool {
        self.width > 0
            && self.height > 0
            && self.width <= i32::MAX as u32
            && self.height <= i32::MAX as u32
            && self.size <= isize::MAX as u64
            && self.modifier == 0
            && self.offset == 0
            && (1..=4).contains(&self.bytes_per_pixel)
            && u64::from(self.width) * u64::from(self.bytes_per_pixel) <= u64::from(self.pitch)
            && u64::from(self.height) * u64::from(self.pitch) <= self.size
    }
}

device_record!(DisplayCommit {
    version: u32,
    flags: u32,
    generation: u64,
    mode: u32,
    layers: u32,
});

device_record!(LayerState {
    id: u32,
    slot: u32,
    enabled: u32,
    z: u32,
    alpha: u32,
    transform: u32,
    src_x: u32,
    src_y: u32,
    src_width: u32,
    src_height: u32,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
});

device_record!(AllocateImages {
    version: u32,
    slots: u32,
    generation: u64,
    epoch: u64,
    writer: u64,
    desktop: u64,
    policy: u32,
    format: u32,
});

device_record!(Present {
    version: u32,
    slot: u32,
    epoch: u64,
    sequence: u64,
    layer: u32,
    damage_count: u32,
    fence: u64,
    value: u64,
    target_ns: u64,
});

device_record!(FencePoint {
    version: u32,
    flags: u32,
    epoch: u64,
    fence: u64,
    value: u64,
    timeout_ns: u64,
});

device_record!(DamageRect {
    x: u32,
    y: u32,
    width: u32,
    height: u32
});

device_record!(CursorUpdate {
    version: u32,
    flags: u32,
    epoch: u64,
    sequence: u64,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    hot_x: u32,
    hot_y: u32,
});

device_record!(DisplayCaps {
    version: u32,
    flags: u32,
    generation: u64,
    layers: u32,
    max_slots: u32,
    max_cursor: u32,
    formats: u64,
    transforms: u32,
    policies: u32,
});
