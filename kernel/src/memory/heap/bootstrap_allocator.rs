use buddy_system_allocator::LockedHeap;
use core::alloc::{GlobalAlloc, Layout};
use core::ptr::{NonNull, write_bytes};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use crate::memory::heap::heap::BOOTSTRAP_HEAP_SIZE;
use crate::memory::paging::layout::heap_range_start;

pub struct BootstrapAllocator {
    inner: LockedHeap<32>,
    init: AtomicBool,
    free_bytes: AtomicUsize,
}

impl BootstrapAllocator {
    pub const fn new() -> Self {
        Self {
            inner: LockedHeap::<32>::empty(),
            init: AtomicBool::new(false),
            free_bytes: AtomicUsize::new(0),
        }
    }

    #[inline(always)]
    unsafe fn ensure_init(&self) { unsafe {
        if !self.init.load(Ordering::Acquire) {
            let mut inner = self.inner.lock();
            if !self.init.load(Ordering::Acquire) {
                inner.init(heap_range_start().as_u64() as usize, BOOTSTRAP_HEAP_SIZE as usize);
                self.free_bytes.store(inner.stats_total_bytes(), Ordering::Relaxed);
                self.init.store(true, Ordering::Release);
            }
        }
    }}

    pub fn free_memory(&self) -> usize {
        self.free_bytes.load(Ordering::Relaxed)
    }
}

unsafe impl GlobalAlloc for BootstrapAllocator {
    #[cold]
    #[inline(never)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 { unsafe {
        self.ensure_init();
        let mut inner = self.inner.lock();
        let ptr = inner.alloc(layout).expect("kernel heap overflow");
        self.free_bytes.store(inner.stats_total_bytes() - inner.stats_alloc_actual(), Ordering::Relaxed);
        ptr.as_ptr()
    }}

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 { unsafe {
        let ptr = self.alloc(layout);
        if !ptr.is_null() {
            write_bytes(ptr, 0, layout.size());
        }
        ptr
    }}

    #[cold]
    #[inline(never)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { unsafe {
        self.ensure_init();
        let mut inner = self.inner.lock();
        inner.dealloc(NonNull::new(ptr).expect("null ptr passed to kernel heap dealloc"), layout);
        self.free_bytes.store(inner.stats_total_bytes() - inner.stats_alloc_actual(), Ordering::Relaxed);
    }}
}
