use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use crate::debug_metadata::{host_hello_received, register_sink};
use crate::platform::current_is_in_interrupt;
use spin::Mutex;

const META_PREFIX: &[u8] = b"\x1eLEEWARD_META ";
const HELLO_COMMAND: &[u8] = b"LEEWARD_META_HELLO version=1";
const MODULE_READY_PREFIX: &[u8] = b"LEEWARD_MODULE_READY id=";
const RX_LINE_CAPACITY: usize = 128;

static INITIALIZED: AtomicBool = AtomicBool::new(false);
static TRANSMIT_FAILED: AtomicBool = AtomicBool::new(false);
static LAST_READY_MODULE: AtomicU32 = AtomicU32::new(0);
pub(crate) static RX_CONTEXT_READY: AtomicBool = AtomicBool::new(false);

struct RxState {
    bytes: [u8; RX_LINE_CAPACITY],
    len: usize,
    overflow: bool,
}

impl RxState {
    const fn new() -> Self {
        Self {
            bytes: [0; RX_LINE_CAPACITY],
            len: 0,
            overflow: false,
        }
    }

    fn reset(&mut self) {
        self.len = 0;
        self.overflow = false;
    }

    fn push(&mut self, byte: u8) {
        if self.overflow {
            return;
        }
        if self.len == self.bytes.len() {
            self.overflow = true;
            return;
        }
        self.bytes[self.len] = byte;
        self.len += 1;
    }
}

static RX_STATE: Mutex<RxState> = Mutex::new(RxState::new());

enum RxEvent {
    None,
    Hello,
    ModuleReady(u32),
}

fn parse_rx_line(mut line: &[u8]) -> RxEvent {
    if line.last() == Some(&b'\r') {
        line = &line[..line.len() - 1];
    }
    let Some(line) = line.strip_prefix(META_PREFIX) else {
        return RxEvent::None;
    };
    if line == HELLO_COMMAND {
        return RxEvent::Hello;
    }
    let Some(bytes) = line.strip_prefix(MODULE_READY_PREFIX) else {
        return RxEvent::None;
    };
    let mut value = 0u32;
    if bytes.is_empty() {
        return RxEvent::None;
    }
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return RxEvent::None;
        }
        let Some(next) = value
            .checked_mul(10)
            .and_then(|value| value.checked_add((byte - b'0') as u32))
        else {
            return RxEvent::None;
        };
        value = next;
    }
    RxEvent::ModuleReady(value)
}

pub fn initialize(
    initialize_serial: impl FnOnce(),
    sink: fn(&[u8]) -> bool,
    read_byte: impl FnMut() -> Option<u8>,
) {
    if INITIALIZED.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        initialize_serial();
        register_sink(sink);
        poll_rx_once(read_byte);
    }
}

pub fn poll_rx_once(mut read_byte: impl FnMut() -> Option<u8>) {
    if !INITIALIZED.load(Ordering::Acquire) || !RX_CONTEXT_READY.load(Ordering::Acquire) {
        return;
    }
    if current_is_in_interrupt() {
        return;
    }
    let mut hello_received = false;
    let mut highest_ready = 0;
    {
        let mut rx = RX_STATE.lock();
        while let Some(byte) = read_byte() {
            if byte != b'\n' {
                rx.push(byte);
                continue;
            }
            if !rx.overflow {
                match parse_rx_line(&rx.bytes[..rx.len]) {
                    RxEvent::None => {}
                    RxEvent::Hello => hello_received = true,
                    RxEvent::ModuleReady(module_id) => {
                        highest_ready = highest_ready.max(module_id)
                    }
                }
            }
            rx.reset();
        }
    }
    if highest_ready != 0 {
        LAST_READY_MODULE.fetch_max(highest_ready, Ordering::AcqRel);
    }
    if hello_received {
        host_hello_received();
    }
}

pub fn write_metadata(bytes: &[u8], mut write_byte: impl FnMut(u8) -> bool) -> bool {
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        for &byte in META_PREFIX.iter().chain(line) {
            if !write_byte(byte) {
                TRANSMIT_FAILED.store(true, Ordering::Release);
                return false;
            }
        }
    }
    true
}

pub fn metadata_sink(
    bytes: &[u8],
    read_byte: impl FnMut() -> Option<u8>,
    write_bytes: impl FnOnce(&[u8]) -> bool,
) -> bool {
    poll_rx_once(read_byte);
    bytes.is_empty() || write_bytes(bytes)
}

pub fn sync_debug_module_load(module_id: u32, mut poll: impl FnMut()) {
    if !RX_CONTEXT_READY.load(Ordering::Acquire) {
        return;
    }
    if current_is_in_interrupt() {
        return;
    }
    while LAST_READY_MODULE.load(Ordering::Acquire) < module_id {
        if TRANSMIT_FAILED.load(Ordering::Acquire) {
            return;
        }
        poll();
        spin_loop();
    }
}
