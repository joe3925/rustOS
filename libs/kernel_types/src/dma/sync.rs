#[cfg(target_arch = "aarch64")]
use core::arch::asm;
#[cfg(not(target_arch = "aarch64"))]
use core::sync::atomic::{Ordering, fence};

#[inline]
pub fn dma_write_barrier() {
    #[cfg(target_arch = "aarch64")]
    unsafe { asm!("dmb oshst", options(nostack, preserves_flags)) };
    #[cfg(not(target_arch = "aarch64"))]
    fence(Ordering::Release);
}

#[inline]
pub fn dma_read_barrier() {
    #[cfg(target_arch = "aarch64")]
    unsafe { asm!("dmb oshld", options(nostack, preserves_flags)) };
    #[cfg(not(target_arch = "aarch64"))]
    fence(Ordering::Acquire);
}

#[cfg(target_arch = "aarch64")]
unsafe fn sync_cache(start: *mut u8, len: usize, invalidate: bool) {
    let ctr: usize;
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags)) };
    let line = 4usize << ((ctr >> 16) & 15);
    let end = start.addr().checked_add(len).expect("DMA cache range overflow");
    let mut address = start.addr() & !(line - 1);
    while address < end && len != 0 {
        if invalidate && address >= start.addr() && end - address >= line {
            unsafe { asm!("dc ivac, {}", in(reg) address, options(nostack, preserves_flags)) };
        } else {
            unsafe { asm!("dc civac, {}", in(reg) address, options(nostack, preserves_flags)) };
        }
        address = address.saturating_add(line);
    }
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
}

pub unsafe fn sync_for_device(start: *mut u8, len: usize) {
    #[cfg(target_arch = "aarch64")]
    unsafe { sync_cache(start, len, false) };
    #[cfg(not(target_arch = "aarch64"))]
    let _ = (start, len);
    dma_write_barrier();
}

pub unsafe fn sync_for_cpu(start: *mut u8, len: usize) {
    dma_read_barrier();
    #[cfg(target_arch = "aarch64")]
    unsafe { sync_cache(start, len, true) };
    #[cfg(not(target_arch = "aarch64"))]
    let _ = (start, len);
}
