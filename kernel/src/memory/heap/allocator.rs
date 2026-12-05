use core::alloc::{GlobalAlloc, Layout};
use core::cmp::min;
use core::ptr::copy_nonoverlapping;
use core::sync::atomic::{AtomicBool, Ordering};
use crate::memory::heap::bootstrap_allocator::BootstrapAllocator;
use crate::memory::heap::mimalloc::{
    enable_mimalloc_impl, get_mimalloc_free_memory, mimalloc_alloc, mimalloc_alloc_zeroed,
    mimalloc_dealloc, mimalloc_realloc, mimalloc_thread_done_impl,
};
use crate::platform::current_is_in_interrupt;
use spin::Mutex;
use super::heap::mimalloc_heap_start;

pub struct KernelAllocator {
    bootstrap: BootstrapAllocator,
    mimalloc_enabled: AtomicBool,
    enable_lock: Mutex<()>,
}

impl KernelAllocator {
    pub const fn new() -> Self {
        Self {
            bootstrap: BootstrapAllocator::new(),
            mimalloc_enabled: AtomicBool::new(false),
            enable_lock: Mutex::new(()),
        }
    }

    pub fn enable_mimalloc(&self) {
        if self.mimalloc_enabled.load(Ordering::Acquire) {
            return;
        }

        let _guard = self.enable_lock.lock();
        if !self.mimalloc_enabled.load(Ordering::Acquire) {
            unsafe {
                enable_mimalloc_impl();
            }
            self.mimalloc_enabled.store(true, Ordering::Release);
        }
    }

    #[inline(always)]
    pub fn mimalloc_enabled(&self) -> bool {
        self.mimalloc_enabled.load(Ordering::Acquire)
    }

    pub fn mimalloc_thread_done(&self) {
        if self.mimalloc_enabled() {
            debug_assert!(
                !current_is_in_interrupt(),
                "mimalloc_thread_done called from interrupt, this shouldn't happen"
            );
            unsafe {
                mimalloc_thread_done_impl();
            }
        }
    }

    pub fn free_memory(&self) -> usize {
        self.bootstrap.free_memory() + get_mimalloc_free_memory()
    }
}

unsafe impl GlobalAlloc for KernelAllocator {
    #[cfg_attr(irq_check, irq::forbidden)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 { unsafe {
        if self.mimalloc_enabled() {
            debug_assert!(
                !current_is_in_interrupt(),
                "Cannot accses allocator from interrupt"
            );
            mimalloc_alloc(layout)
        } else {
            self.bootstrap.alloc(layout)
        }
    }}

    #[cfg_attr(irq_check, irq::forbidden)]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 { unsafe {
        if self.mimalloc_enabled() {
            debug_assert!(
                !current_is_in_interrupt(),
                "Cannot accses allocator from interrupt"
            );
            mimalloc_alloc_zeroed(layout)
        } else {
            self.bootstrap.alloc_zeroed(layout)
        }
    }}

    #[cfg_attr(irq_check, irq::forbidden)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { unsafe {
        if ptr.is_null() {
            return;
        }

        if ptr.addr() >= mimalloc_heap_start() {
            debug_assert!(
                !current_is_in_interrupt(),
                "Cannot accses allocator from interrupt"
            );
            mimalloc_dealloc(ptr, layout)
        } else {
            self.bootstrap.dealloc(ptr, layout)
        }
    }}

    #[cfg_attr(irq_check, irq::forbidden)]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 { unsafe {
        if ptr.is_null() {
            return self.alloc(Layout::from_size_align_unchecked(new_size, layout.align()));
        }

        if ptr.addr() >= mimalloc_heap_start() {
            debug_assert!(
                !current_is_in_interrupt(),
                "Cannot accses allocator from interrupt"
            );
            mimalloc_realloc(ptr, layout, new_size)
        } else {
            let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
            let new_ptr = self.alloc(new_layout);
            if !new_ptr.is_null() {
                copy_nonoverlapping(
                    ptr,
                    new_ptr,
                    min(layout.size(), new_size),
                );
                self.bootstrap.dealloc(ptr, layout);
            }
            new_ptr
        }
    }}
}
