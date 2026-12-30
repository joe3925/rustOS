use alloc::alloc::{Layout, alloc, dealloc};
use core::ptr::NonNull;
#[cfg(feature = "executor")]
use crate::sync::atomic::{AtomicUsize, Ordering};

#[cfg(feature = "executor")]
pub(crate) struct FutureBlock {
    pub layout: Layout,
    pub refs: AtomicUsize,
}

#[cfg(feature = "executor")]
impl FutureBlock {
    #[inline]
    pub(crate) unsafe fn release(ptr: NonNull<Self>, count: usize) {
        let block = unsafe { ptr.as_ref() };
        if block.refs.fetch_sub(count, Ordering::AcqRel) == count {
            let layout = block.layout;
            unsafe {
                ptr.drop_in_place();
                dealloc(ptr.as_ptr().cast(), layout);
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum FutureStorage {
    Heap(Layout),
    #[cfg(feature = "executor")]
    Shared(NonNull<FutureBlock>),
}

#[derive(Debug)]
pub struct FutureAllocation {
    pub ptr: NonNull<()>,
    pub storage: FutureStorage,
}

const _: () = assert!(size_of::<Option<FutureAllocation>>() == 3 * size_of::<usize>());

unsafe impl Send for FutureAllocation {}

impl FutureAllocation {
    #[inline]
    pub(crate) fn allocate(size: usize, align: usize) -> Option<Self> {
        let layout = Layout::from_size_align(size.max(1), align.max(1)).ok()?;
        let ptr = NonNull::new(unsafe { alloc(layout) }.cast())?;
        Some(Self { ptr, storage: FutureStorage::Heap(layout) })
    }

    #[inline]
    pub(crate) unsafe fn release(self) {
        match self.storage {
            FutureStorage::Heap(layout) => unsafe { dealloc(self.ptr.as_ptr().cast(), layout) },
            #[cfg(feature = "executor")]
            FutureStorage::Shared(block) => unsafe { FutureBlock::release(block, 1) },
        }
    }
}
