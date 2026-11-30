use core::hint::spin_loop;
use core::mem::forget;
use core::sync::atomic::{AtomicUsize, Ordering};
use crate::memory::paging::mmio::map_physical_pages;
use crate::platform::ConsolePlatform;
use crate::sync_platform::IrqSafeMutex;
use kernel_types::arch::PhysAddr;
use kernel_types::memory::PhysicalMappingCache;
use kernel_types::status::PageMapError;
use super::debug::poll_rx_once;
use super::platform::Aarch64Platform;

const UART_BASE: usize = 0x0900_0000;
const UART_MAPPING_SIZE: u64 = 0x1000;

const UART_DATA: usize = 0;
const UART_FLAGS: usize = 6;

const UART_RX_EMPTY: u32 = 1 << 4;
const UART_TX_FULL: u32 = 1 << 5;

const META_PREFIX: &[u8] = b"\x1eRUSTOS_META ";

static UART_VIRT_BASE: AtomicUsize = AtomicUsize::new(UART_BASE);
static WRITE_LOCK: IrqSafeMutex<()> = IrqSafeMutex::new(());

#[inline]
fn register(index: usize) -> *mut u32 {
    (UART_VIRT_BASE.load(Ordering::Relaxed) as *mut u32).wrapping_add(index)
}

#[inline]
fn try_write_byte_unlocked(byte: u8) -> bool {
    if unsafe { register(UART_FLAGS).read_volatile() } & UART_TX_FULL != 0 {
        false
    } else {
        unsafe {
            register(UART_DATA).write_volatile(byte as u32);
        }

        true
    }
}

#[inline]
fn write_byte_unlocked(byte: u8) {
    while !try_write_byte_unlocked(byte) {
        spin_loop();
    }
}

fn write_bytes_unlocked(bytes: &[u8]) {
    for &byte in bytes {
        write_byte_unlocked(byte);
    }
}

pub(crate) fn write_byte(byte: u8) {
    let _guard = WRITE_LOCK.lock();
    write_byte_unlocked(byte);
}

pub(crate) fn try_write_byte(byte: u8) -> bool {
    let Some(_guard) = WRITE_LOCK.try_lock() else {
        return false;
    };

    try_write_byte_unlocked(byte)
}

pub(crate) fn try_read_byte() -> Option<u8> {
    if unsafe { register(UART_FLAGS).read_volatile() } & UART_RX_EMPTY != 0 {
        None
    } else {
        Some(unsafe { register(UART_DATA).read_volatile() as u8 })
    }
}

pub(crate) fn write_metadata_bytes(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }

    let _guard = WRITE_LOCK.lock();

    let mut start = 0;

    for (index, &byte) in bytes.iter().enumerate() {
        if byte != b'\n' {
            continue;
        }

        write_bytes_unlocked(META_PREFIX);
        write_bytes_unlocked(&bytes[start..=index]);

        start = index + 1;
    }

    if start < bytes.len() {
        write_bytes_unlocked(META_PREFIX);
        write_bytes_unlocked(&bytes[start..]);
    }
}

impl ConsolePlatform for Aarch64Platform {
    fn init_early_serial_mapping() -> Result<(), PageMapError> {
        let mapped = map_physical_pages(
            PhysAddr::new(UART_BASE as u64),
            UART_MAPPING_SIZE,
            PhysicalMappingCache::Uncached,
        )?;

        UART_VIRT_BASE.store(mapped.address().as_u64() as usize, Ordering::Release);
        forget(mapped);

        Ok(())
    }

    fn serial_write_bytes(bytes: &[u8]) {
        poll_rx_once();

        let _guard = WRITE_LOCK.lock();
        write_bytes_unlocked(bytes);
    }
}
