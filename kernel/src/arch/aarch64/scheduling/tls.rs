use core::sync::atomic::Ordering;
use crate::arch::tls::mimalloc_heap_for_thread;
use crate::platform::CpuPlatform;
use super::super::platform::Aarch64Platform;

pub use crate::arch::tls::KernelTls;

pub(crate) unsafe fn activate(tls_array_pointer: u64) {
    let percpu = Aarch64Platform::current_percpu();
    let heap = unsafe { mimalloc_heap_for_thread(tls_array_pointer) };
    percpu.tls_array_pointer.store(tls_array_pointer, Ordering::Release);
    percpu.mimalloc_heap.store(heap, Ordering::Release);
}
