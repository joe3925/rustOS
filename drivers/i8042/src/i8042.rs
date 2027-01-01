use core::hint::spin_loop;
use core::time::Duration;
use kernel_api::kernel_types::port::Port;
use kernel_api::runtime::{Instant, sleep};

pub const DATA: u16 = 0x60;
pub const STATUS: u16 = 0x64;
pub const OUTPUT_FULL: u8 = 1;
pub const AUXILIARY: u8 = 1 << 5;
pub const ERROR: u8 = 0xc0;
pub const ACK: u8 = 0xfa;
pub const RESEND: u8 = 0xfe;

pub fn write(port: u16, value: u8) -> bool {
    let deadline = Instant::after(Duration::from_millis(10));
    let mut status = Port::<u8>::new(STATUS);
    while unsafe { status.read() } & 2 != 0 {
        if Instant::now() >= deadline {
            return false;
        }
        spin_loop();
    }
    unsafe { Port::<u8>::new(port).write(value) };
    true
}

pub async fn reply(auxiliary: bool) -> Option<u8> {
    let deadline = Instant::after(Duration::from_millis(100));
    let mut status = Port::<u8>::new(STATUS);
    let mut data = Port::<u8>::new(DATA);
    while Instant::now() < deadline {
        let flags = unsafe { status.read() };
        if flags & OUTPUT_FULL == 0 {
            sleep(Duration::from_millis(1)).await;
            continue;
        }
        let value = unsafe { data.read() };
        if flags & ERROR == 0 && (flags & AUXILIARY != 0) == auxiliary {
            return Some(value);
        }
    }
    None
}

pub async fn send(auxiliary: bool, command: u8) -> bool {
    for _ in 0..3 {
        if auxiliary && !write(STATUS, 0xd4) || !write(DATA, command) {
            return false;
        }
        match reply(auxiliary).await {
            Some(ACK) => return true,
            Some(RESEND) => continue,
            _ => return false,
        }
    }
    false
}
