use alloc::vec::Vec;
use core::cell::UnsafeCell;
use crate::platform::{ActivePlatform, CpuPlatform};

/// Per-CPU storage backed by a Vec.
///
/// Access is unsafe because callers must prevent CPU migration and must ensure
/// initialization or resizing cannot race outstanding references.
pub struct PerCpuVec<T> {
    data: UnsafeCell<Vec<T>>,
}

unsafe impl<T: Send> Send for PerCpuVec<T> {}
unsafe impl<T: Send> Sync for PerCpuVec<T> {}

impl<T> PerCpuVec<T> {
    pub const fn new() -> Self {
        Self {
            data: UnsafeCell::new(Vec::new()),
        }
    }

    /// Initialize storage for n CPUs. Must be called before any get() calls.
    /// # Safety
    /// No references into this storage may exist while it is initialized.
    pub unsafe fn init(&self, n: usize, f: impl Fn() -> T) {
        let v = unsafe { &mut *self.data.get() };
        v.clear();
        for _ in 0..n {
            v.push(f());
        }
    }

    /// Get reference to current CPU's slot.
    #[inline]
    /// # Safety
    /// Storage must be initialized and the caller must remain on the current
    /// CPU for the lifetime of the returned reference.
    pub unsafe fn get(&self) -> &T {
        let id = ActivePlatform::current_cpu_id();
        unsafe { &(&*self.data.get())[id] }
    }

    /// Get mutable reference to current CPU's slot
    #[inline]
    /// # Safety
    /// In addition to `get`'s requirements, this CPU's slot must not already be
    /// borrowed.
    pub unsafe fn get_mut(&self) -> &mut T {
        let id = ActivePlatform::current_cpu_id();
        unsafe { &mut (&mut *self.data.get())[id] }
    }

    /// Get by explicit platform CPU ID.
    #[inline]
    /// # Safety
    /// The selected CPU slot must be initialized and cannot be mutated for the
    /// lifetime of the returned reference.
    pub unsafe fn get_by_id(&self, id: usize) -> &T {
        unsafe { &(&*self.data.get())[id] }
    }

    /// Get mutable reference by explicit ID
    #[inline]
    /// # Safety
    /// The caller must have exclusive access to the selected CPU slot.
    pub unsafe fn get_mut_by_id(&self, id: usize) -> &mut T {
        unsafe { &mut (&mut *self.data.get())[id] }
    }

    /// Unsafe iterator - caller ensures no concurrent modification
    pub unsafe fn iter(&self) -> impl Iterator<Item = &T> { unsafe {
        (*self.data.get()).iter()
    }}

    /// Set value at explicit ID, growing the vec if necessary.
    /// Useful for cases where IDs may not be sequential or pre-initialized.
    /// # Safety
    /// No references into this storage may exist if this operation can replace
    /// an element or reallocate the backing vector.
    pub unsafe fn set_by_id(&self, id: usize, value: T, default: impl Fn() -> T) {
        let v = unsafe { &mut *self.data.get() };
        if id >= v.len() {
            v.resize_with(id + 1, default);
        }
        v[id] = value;
    }
}
