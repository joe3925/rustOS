use kernel_api::protocol::input::{InputReport, PointerReport};

pub(crate) struct Mouse {
    device_id: u8,
    packet: [u8; 4],
    index: usize,
    side_buttons: u32,
    last_byte_ns: u64,
}

impl Mouse {
    pub(crate) const fn new(device_id: u8) -> Self {
        Self {
            device_id,
            packet: [0; 4],
            index: 0,
            side_buttons: 0,
            last_byte_ns: 0,
        }
    }

    pub(crate) fn reset(&mut self) {
        *self = Self::new(self.device_id);
    }

    pub(crate) fn push(&mut self, byte: u8, timestamp_ns: u64) -> Option<InputReport> {
        if timestamp_ns.saturating_sub(self.last_byte_ns) > 100_000_000 {
            self.index = 0;
        }
        self.last_byte_ns = timestamp_ns;
        if self.index == 0 && byte & 0x08 == 0 {
            return None;
        }
        self.packet[self.index] = byte;
        self.index += 1;
        let size = 3 + usize::from(matches!(self.device_id, 3 | 4));
        if self.index < size {
            return None;
        }
        self.index = 0;
        let [flags, x, y, extra] = self.packet;
        let dx = if flags & 0x40 == 0 {
            i32::from(x) - (i32::from(flags & 0x10) << 4)
        } else {
            0
        };
        let dy = if flags & 0x80 == 0 {
            (i32::from(flags & 0x20) << 3) - i32::from(y)
        } else {
            0
        };
        let (wheel_x, wheel_y) = match self.device_id {
            3 => (0, -i32::from(extra as i8)),
            4 => match extra >> 6 {
                0 => {
                    self.side_buttons = u32::from(extra & 0x30) >> 1;
                    (0, -i32::from((extra << 4) as i8 >> 4))
                }
                1 => (-i32::from((extra << 2) as i8 >> 2), 0),
                2 => (0, -i32::from((extra << 2) as i8 >> 2)),
                _ => (0, 0),
            },
            _ => (0, 0),
        };
        Some(InputReport::Pointer(PointerReport {
            timestamp_ns,
            dx,
            dy,
            wheel_x,
            wheel_y,
            buttons: u32::from(flags & 0x07) | self.side_buttons,
        }))
    }
}
