use core::sync::atomic::{AtomicU64, Ordering};

pub const INPUT_INTERFACE: &str = "leeward.input";
pub const IOCTL_INPUT_ENUMERATE: u32 = 0x4900;
pub const IOCTL_INPUT_QUERY: u32 = 0x4901;
pub const IOCTL_INPUT_ACQUIRE: u32 = 0x4902;
pub const IOCTL_INPUT_RELEASE: u32 = 0x4903;
pub const IOCTL_INPUT_STATE: u32 = 0x4904;
pub const IOCTL_INPUT_SET_OUTPUT: u32 = 0x4905;
pub const INPUT_AVAILABLE: u32 = 0x4906;
pub const INPUT_VERSION: u32 = 1;
pub const INPUT_CAPACITY: usize = 2048;

pub const KEY: u16 = 1;
pub const POINTER: u16 = 2;
pub const RESET: u16 = 3;
pub const DEVICE_ADDED: u16 = 4;
pub const DEVICE_REMOVED: u16 = 5;
pub const CAP_KEYBOARD: u32 = 1;
pub const CAP_POINTER: u32 = 2;
pub const CAP_WHEEL: u32 = 4;

device_record!(InputDevice {
    id: u64,
    capabilities: u32,
});

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputEvent {
    pub timestamp_ns: u64,
    pub device_id: u64,
    pub kind: u16,
    pub flags: u16,
    pub collection: u32,
    pub data: [u32; 6],
}

impl InputEvent {
    pub const SIZE: usize = 48;

    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[..8].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.device_id.to_le_bytes());
        bytes[16..18].copy_from_slice(&self.kind.to_le_bytes());
        bytes[18..20].copy_from_slice(&self.flags.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.collection.to_le_bytes());
        for (chunk, field) in bytes[24..].chunks_exact_mut(4).zip(self.data) {
            chunk.copy_from_slice(&field.to_le_bytes());
        }
        bytes
    }

    pub fn from_le_bytes(bytes: [u8; Self::SIZE]) -> Self {
        let mut data = [0; 6];
        for (field, chunk) in data.iter_mut().zip(bytes[24..].chunks_exact(4)) {
            *field = u32::from_le_bytes(chunk.try_into().unwrap());
        }
        Self {
            timestamp_ns: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            device_id: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            kind: u16::from_le_bytes(bytes[16..18].try_into().unwrap()),
            flags: u16::from_le_bytes(bytes[18..20].try_into().unwrap()),
            collection: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
            data,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputState {
    pub sequence: u64,
    pub pressed: [u64; 4],
    pub buttons: u32,
    pub total_x: i64,
    pub total_y: i64,
    pub total_wheel_x: i64,
    pub total_wheel_y: i64,
}

impl InputState {
    pub const SIZE: usize = 76;

    pub fn to_le_bytes(self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[..8].copy_from_slice(&self.sequence.to_le_bytes());
        for (chunk, keys) in bytes[8..40].chunks_exact_mut(8).zip(self.pressed) {
            chunk.copy_from_slice(&keys.to_le_bytes());
        }
        bytes[40..44].copy_from_slice(&self.buttons.to_le_bytes());
        let totals = [
            self.total_x,
            self.total_y,
            self.total_wheel_x,
            self.total_wheel_y,
        ];
        for (chunk, total) in bytes[44..].chunks_exact_mut(8).zip(totals) {
            chunk.copy_from_slice(&total.to_le_bytes());
        }
        bytes
    }

    pub fn from_le_bytes(bytes: [u8; Self::SIZE]) -> Self {
        let mut pressed = [0; 4];
        for (keys, chunk) in pressed.iter_mut().zip(bytes[8..40].chunks_exact(8)) {
            *keys = u64::from_le_bytes(chunk.try_into().unwrap());
        }
        Self {
            sequence: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            pressed,
            buttons: u32::from_le_bytes(bytes[40..44].try_into().unwrap()),
            total_x: i64::from_le_bytes(bytes[44..52].try_into().unwrap()),
            total_y: i64::from_le_bytes(bytes[52..60].try_into().unwrap()),
            total_wheel_x: i64::from_le_bytes(bytes[60..68].try_into().unwrap()),
            total_wheel_y: i64::from_le_bytes(bytes[68..76].try_into().unwrap()),
        }
    }

    pub fn apply(&mut self, event: &InputEvent) {
        self.sequence = self.sequence.wrapping_add(1);
        let data = event.data;
        match event.kind {
            KEY if data[0] < 256 => {
                let keys = &mut self.pressed[data[0] as usize / 64];
                let mask = 1u64 << (data[0] % 64);
                if data[1] != 0 {
                    *keys |= mask;
                } else {
                    *keys &= !mask;
                }
            }
            POINTER => {
                self.total_x = self.total_x.wrapping_add(data[0] as i32 as i64);
                self.total_y = self.total_y.wrapping_add(data[1] as i32 as i64);
                self.total_wheel_x = self.total_wheel_x.wrapping_add(data[2] as i32 as i64);
                self.total_wheel_y = self.total_wheel_y.wrapping_add(data[3] as i32 as i64);
                self.buttons = data[4];
            }
            RESET | DEVICE_REMOVED => {
                self.pressed = [0; 4];
                self.buttons = 0;
            }
            _ => {}
        }
    }
}

#[repr(C, align(64))]
pub struct InputConsumer {
    pub armed: AtomicU64,
}

#[repr(C, align(64))]
pub struct InputProducer {
    pub published: AtomicU64,
    pub generation: u64,
    pub capacity: u32,
    pub event_size: u32,
    pub version: u32,
    pub live: AtomicU64,
}

#[repr(C, align(64))]
pub struct InputSlot {
    stamp: AtomicU64,
    payload: [AtomicU64; 6],
}

impl InputSlot {
    pub fn publish(&self, sequence: u64, event: InputEvent) {
        let stamp = sequence.wrapping_mul(2);
        self.stamp.store(stamp | 1, Ordering::SeqCst);
        for (field, bytes) in self.payload.iter().zip(event.to_le_bytes().chunks_exact(8)) {
            field.store(
                u64::from_le_bytes(bytes.try_into().unwrap()),
                Ordering::SeqCst,
            );
        }
        self.stamp.store(stamp.wrapping_add(2), Ordering::SeqCst);
    }

    pub fn read(&self, sequence: u64) -> Option<InputEvent> {
        let expected = sequence.wrapping_mul(2).wrapping_add(2);
        if self.stamp.load(Ordering::SeqCst) != expected {
            return None;
        }
        let mut bytes = [0; InputEvent::SIZE];
        for (chunk, field) in bytes.chunks_exact_mut(8).zip(&self.payload) {
            chunk.copy_from_slice(&field.load(Ordering::SeqCst).to_le_bytes());
        }
        (self.stamp.load(Ordering::SeqCst) == expected).then(|| InputEvent::from_le_bytes(bytes))
    }
}
