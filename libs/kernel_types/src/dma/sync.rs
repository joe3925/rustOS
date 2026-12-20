pub use crate::arch::dma::{dma_read_barrier, dma_write_barrier};
use crate::arch::dma::sync_cache;

pub unsafe fn sync_for_device(start: *mut u8, len: usize) {
    unsafe { sync_cache(start, len, false) };
    dma_write_barrier();
}

pub unsafe fn sync_for_cpu(start: *mut u8, len: usize) {
    dma_read_barrier();
    unsafe { sync_cache(start, len, true) };
}
