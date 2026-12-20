use core::arch::asm;

#[inline]
pub fn dma_write_barrier() {
    unsafe { asm!("dmb oshst", options(nostack, preserves_flags)) };
}

#[inline]
pub fn dma_read_barrier() {
    unsafe { asm!("dmb oshld", options(nostack, preserves_flags)) };
}

pub(crate) unsafe fn sync_cache(start: *mut u8, len: usize, invalidate: bool) {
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
