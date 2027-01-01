use kernel_api::protocol::input::{InputReport, KeyboardReport};

const PAUSE: [u8; 8] = [0xe1, 0x14, 0x77, 0xe1, 0xf0, 0x14, 0xf0, 0x77];

pub(crate) struct Keyboard {
    extended: bool,
    release: bool,
    pause_index: usize,
    pause_release: Option<u64>,
    last_byte_ns: u64,
}

impl Keyboard {
    pub(crate) const fn new() -> Self {
        Self {
            extended: false,
            release: false,
            pause_index: 0,
            pause_release: None,
            last_byte_ns: 0,
        }
    }

    pub(crate) fn reset(&mut self) {
        *self = Self::new();
    }

    pub(crate) fn take_pending(&mut self) -> Option<InputReport> {
        let timestamp_ns = self.pause_release.take()?;
        Some(InputReport::Keyboard(KeyboardReport {
            timestamp_ns,
            usage: 0x48,
            pressed: false,
        }))
    }

    pub(crate) fn push(&mut self, byte: u8, timestamp_ns: u64) -> Option<InputReport> {
        if timestamp_ns.saturating_sub(self.last_byte_ns) > 100_000_000 {
            self.reset();
        }
        self.last_byte_ns = timestamp_ns;
        if self.pause_index != 0 {
            if byte == PAUSE[self.pause_index] {
                self.pause_index += 1;
                if self.pause_index != PAUSE.len() {
                    return None;
                }
                self.pause_index = 0;
                self.pause_release = Some(timestamp_ns);
                return Some(InputReport::Keyboard(KeyboardReport {
                    timestamp_ns,
                    usage: 0x48,
                    pressed: true,
                }));
            }
            self.pause_index = 0;
        }
        match byte {
            0xe0 => {
                self.extended = true;
                self.release = false;
                return None;
            }
            0xe1 => {
                self.extended = false;
                self.release = false;
                self.pause_index = 1;
                return None;
            }
            0xf0 => {
                self.release = true;
                return None;
            }
            0x00 | 0xaa | 0xfc | 0xfd | 0xff => {
                self.reset();
                return Some(InputReport::Reset(timestamp_ns));
            }
            0xfa | 0xfe => return None,
            _ => {}
        }

        let pressed = !self.release;
        let extended = self.extended;
        self.extended = false;
        self.release = false;
        let usage = if extended {
            match byte {
                0x11 => 0xe6,
                0x14 => 0xe4,
                0x1f => 0xe3,
                0x21 => 0x81,
                0x23 => 0x7f,
                0x27 => 0xe7,
                0x2f => 0x65,
                0x32 => 0x80,
                0x4a => 0x54,
                0x5a => 0x58,
                0x69 => 0x4d,
                0x6b => 0x50,
                0x6c => 0x4a,
                0x70 => 0x49,
                0x71 => 0x4c,
                0x72 => 0x51,
                0x74 => 0x4f,
                0x75 => 0x52,
                0x7a => 0x4e,
                0x7c => 0x46,
                0x7d => 0x4b,
                0x7e => 0x48,
                _ => return None,
            }
        } else {
            match byte {
                0x1c => 0x04,
                0x32 => 0x05,
                0x21 => 0x06,
                0x23 => 0x07,
                0x24 => 0x08,
                0x2b => 0x09,
                0x34 => 0x0a,
                0x33 => 0x0b,
                0x43 => 0x0c,
                0x3b => 0x0d,
                0x42 => 0x0e,
                0x4b => 0x0f,
                0x3a => 0x10,
                0x31 => 0x11,
                0x44 => 0x12,
                0x4d => 0x13,
                0x15 => 0x14,
                0x2d => 0x15,
                0x1b => 0x16,
                0x2c => 0x17,
                0x3c => 0x18,
                0x2a => 0x19,
                0x1d => 0x1a,
                0x22 => 0x1b,
                0x35 => 0x1c,
                0x1a => 0x1d,
                0x16 => 0x1e,
                0x1e => 0x1f,
                0x26 => 0x20,
                0x25 => 0x21,
                0x2e => 0x22,
                0x36 => 0x23,
                0x3d => 0x24,
                0x3e => 0x25,
                0x46 => 0x26,
                0x45 => 0x27,
                0x5a => 0x28,
                0x76 => 0x29,
                0x66 => 0x2a,
                0x0d => 0x2b,
                0x29 => 0x2c,
                0x4e => 0x2d,
                0x55 => 0x2e,
                0x54 => 0x2f,
                0x5b => 0x30,
                0x5d => 0x31,
                0x4c => 0x33,
                0x52 => 0x34,
                0x0e => 0x35,
                0x41 => 0x36,
                0x49 => 0x37,
                0x4a => 0x38,
                0x58 => 0x39,
                0x05 => 0x3a,
                0x06 => 0x3b,
                0x04 => 0x3c,
                0x0c => 0x3d,
                0x03 => 0x3e,
                0x0b => 0x3f,
                0x83 => 0x40,
                0x0a => 0x41,
                0x01 => 0x42,
                0x09 => 0x43,
                0x78 => 0x44,
                0x07 => 0x45,
                0x84 => 0x46,
                0x7e => 0x47,
                0x77 => 0x53,
                0x7c => 0x55,
                0x7b => 0x56,
                0x79 => 0x57,
                0x69 => 0x59,
                0x72 => 0x5a,
                0x7a => 0x5b,
                0x6b => 0x5c,
                0x73 => 0x5d,
                0x74 => 0x5e,
                0x6c => 0x5f,
                0x75 => 0x60,
                0x7d => 0x61,
                0x70 => 0x62,
                0x71 => 0x63,
                0x61 => 0x64,
                0x14 => 0xe0,
                0x12 => 0xe1,
                0x11 => 0xe2,
                0x59 => 0xe5,
                _ => return None,
            }
        };
        Some(InputReport::Keyboard(KeyboardReport {
            timestamp_ns,
            usage,
            pressed,
        }))
    }
}
