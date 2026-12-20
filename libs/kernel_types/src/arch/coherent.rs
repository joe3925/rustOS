use core::sync::atomic::{Ordering, fence};

#[inline]
pub fn dma_write_barrier() {
    fence(Ordering::Release);
}

#[inline]
pub fn dma_read_barrier() {
    fence(Ordering::Acquire);
}

#[inline]
pub(crate) unsafe fn sync_cache(_start: *mut u8, _len: usize, _invalidate: bool) {}
