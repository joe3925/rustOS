use alloc::boxed::Box;
use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::ptr::with_exposed_provenance_mut;
use crate::sync::{AtomicU128, UnsafeCell};
use crate::sync::atomic::{AtomicIsize, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use crate::sync::atomic::Ordering::SeqCst;

const HEAD_REF: u128 = 1 << 64;

struct TreiberNode<T> {
    data: UnsafeCell<MaybeUninit<T>>,
    next: u128,
    internal_refs: AtomicIsize,
}

#[repr(C)]
pub struct TreiberStack<T> {
    head: AtomicU128,
    len: AtomicUsize,
    marker: PhantomData<T>,
}

unsafe impl<T: Send> Sync for TreiberStack<T> {}

impl<T> TreiberStack<T> {
    #[cfg(not(any(loom, feature = "loom")))]
    pub const fn new() -> Self {
        Self {
            head: AtomicU128::new(0),
            len: AtomicUsize::new(0),
            marker: PhantomData,
        }
    }

    #[cfg(any(loom, feature = "loom"))]
    pub fn new() -> Self {
        Self {
            head: AtomicU128::new(0),
            len: AtomicUsize::new(0),
            marker: PhantomData,
        }
    }

    pub fn len(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }

    pub fn is_empty(&self) -> bool {
        self.head.load(SeqCst) == 0
    }

    pub fn push(&self, data: T) {
        let node = Box::into_raw(Box::new(TreiberNode {
            data: UnsafeCell::new(MaybeUninit::new(data)),
            next: self.head.load(SeqCst),
            internal_refs: AtomicIsize::new(0),
        }));
        let new = HEAD_REF | node.expose_provenance() as u128;
        self.len.fetch_add(1, Ordering::Release);
        loop {
            let head = unsafe { (*node).next };
            match self.head.compare_exchange_weak(head, new, SeqCst, SeqCst) {
                Ok(_) => return,
                Err(current) => unsafe { (*node).next = current },
            }
        }
    }

    pub fn pop(&self) -> Option<T> {
        let mut head = self.head.load(SeqCst);
        while head != 0 {
            assert!(head >> 64 < isize::MAX as u128);
            let mut pinned = head + HEAD_REF;
            match self.head.compare_exchange_weak(head, pinned, SeqCst, SeqCst) {
                Ok(_) => {}
                Err(current) => {
                    head = current;
                    continue;
                }
            }

            let node = with_exposed_provenance_mut::<TreiberNode<T>>(pinned as usize);
            let next = unsafe { (*node).next };
            let (value, delta) = loop {
                match self.head.compare_exchange_weak(pinned, next, SeqCst, SeqCst) {
                    Ok(_) => {
                        self.len.fetch_sub(1, Ordering::AcqRel);
                        let data = unsafe { (*node).data.with_mut(|value| (*value).assume_init_read()) };
                        break (Some(data), (pinned >> 64) as isize - 2);
                    }
                    Err(current) if current as usize == pinned as usize => pinned = current,
                    Err(current) => {
                        head = current;
                        break (None, -1);
                    }
                }
            };
            if unsafe { (*node).internal_refs.fetch_add(delta, Ordering::AcqRel) } == -delta {
                unsafe { drop(Box::from_raw(node)) };
            }
            if value.is_some() {
                return value;
            }
        }
        None
    }
}

impl<T> Drop for TreiberStack<T> {
    fn drop(&mut self) {
        while self.pop().is_some() {}
    }
}

impl<T> Default for TreiberStack<T> {
    fn default() -> Self {
        Self::new()
    }
}

const NULL_INDEX: u32 = u32::MAX;

#[repr(C)]
struct BoundedTreiberNode<T> {
    data: UnsafeCell<MaybeUninit<T>>,
    next: AtomicU32,
}

#[repr(C)]
pub struct BoundedTreiberStack<T> {
    head: AtomicU64,
    free: AtomicU64,
    nodes: Vec<BoundedTreiberNode<T>>,
    len: AtomicUsize,
}

unsafe impl<T: Send> Send for BoundedTreiberStack<T> {}
unsafe impl<T: Send> Sync for BoundedTreiberStack<T> {}

impl<T> BoundedTreiberStack<T> {
    pub fn new(capacity: usize) -> Self {
        Self::try_new(capacity).expect("failed to allocate BoundedTreiberStack")
    }

    pub fn try_new(capacity: usize) -> Result<Self, TryReserveError> {
        if capacity >= NULL_INDEX as usize {
            panic!("BoundedTreiberStack capacity too large");
        }

        let mut nodes = Vec::new();
        nodes.try_reserve_exact(capacity)?;

        let mut i = 0usize;
        while i < capacity {
            let next = if i + 1 < capacity {
                (i + 1) as u32
            } else {
                NULL_INDEX
            };

            nodes.push(BoundedTreiberNode {
                data: UnsafeCell::new(MaybeUninit::uninit()),
                next: AtomicU32::new(next),
            });

            i += 1;
        }

        let free = if capacity == 0 { NULL_INDEX } else { 0 };

        Ok(Self {
            head: AtomicU64::new(Self::pack(NULL_INDEX, 0)),
            free: AtomicU64::new(Self::pack(free, 0)),
            nodes,
            len: AtomicUsize::new(0),
        })
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.nodes.len()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        let packed = self.head.load(Ordering::Acquire);
        let (idx, _) = Self::unpack(packed);

        idx == NULL_INDEX
    }

    #[inline]
    pub fn try_push(&self, data: T) -> Result<(), T> {
        let idx = match self.pop_index(&self.free) {
            Some(idx) => idx,
            None => return Err(data),
        };

        unsafe {
            self.nodes.get_unchecked(idx as usize).data.with_mut(|value| (*value).write(data));
        }

        self.len.fetch_add(1, Ordering::Release);
        self.push_index(&self.head, idx);

        Ok(())
    }

    #[inline]
    pub fn push(&self, data: T) {
        if self.try_push(data).is_err() {
            panic!("BoundedTreiberStack full");
        }
    }

    #[inline]
    pub fn pop(&self) -> Option<T> {
        let idx = self.pop_index(&self.head)?;

        self.len.fetch_sub(1, Ordering::AcqRel);

        let data =
            unsafe { self.nodes.get_unchecked(idx as usize).data.with_mut(|value| (*value).assume_init_read()) };

        self.push_index(&self.free, idx);

        Some(data)
    }

    pub fn drain_fifo<F>(&self, mut f: F)
    where
        F: FnMut(T),
    {
        let mut list = self.take_all_indices();
        let mut reversed = NULL_INDEX;
        let mut count = 0usize;

        while list != NULL_INDEX {
            let idx = list;

            unsafe {
                let node = self.nodes.get_unchecked(idx as usize);
                list = node.next.load(Ordering::Relaxed);
                node.next.store(reversed, Ordering::Relaxed);
            }

            reversed = idx;
            count += 1;
        }

        if count != 0 {
            self.len.fetch_sub(count, Ordering::AcqRel);
        }

        while reversed != NULL_INDEX {
            let idx = reversed;

            let data = unsafe {
                let node = self.nodes.get_unchecked(idx as usize);
                reversed = node.next.load(Ordering::Relaxed);
                node.data.with_mut(|value| (*value).assume_init_read())
            };

            self.push_index(&self.free, idx);
            f(data);
        }
    }

    pub fn remove_one_by<F>(&self, mut pred: F) -> Option<T>
    where
        F: FnMut(&T) -> bool,
    {
        let mut list = self.take_all_indices();
        let mut keep = NULL_INDEX;
        let mut removed = None;

        while list != NULL_INDEX {
            let idx = list;

            unsafe {
                let node = self.nodes.get_unchecked(idx as usize);
                let next = node.next.load(Ordering::Relaxed);

                if removed.is_none() && node.data.with(|value| pred((*value).assume_init_ref())) {
                    let data = node.data.with_mut(|value| (*value).assume_init_read());
                    self.push_index(&self.free, idx);
                    removed = Some(data);
                } else {
                    node.next.store(keep, Ordering::Relaxed);
                    keep = idx;
                }

                list = next;
            }
        }

        while keep != NULL_INDEX {
            let idx = keep;

            unsafe {
                let node = self.nodes.get_unchecked(idx as usize);
                keep = node.next.load(Ordering::Relaxed);
            }

            self.push_index(&self.head, idx);
        }

        if removed.is_some() {
            self.len.fetch_sub(1, Ordering::AcqRel);
        }

        removed
    }

    #[inline]
    fn push_index(&self, stack: &AtomicU64, idx: u32) {
        loop {
            let old = stack.load(Ordering::Acquire);
            let (old_idx, old_tag) = Self::unpack(old);

            unsafe {
                self.nodes
                    .get_unchecked(idx as usize)
                    .next
                    .store(old_idx, Ordering::Relaxed);
            }

            let new = Self::pack(idx, old_tag.wrapping_add(1));

            if stack
                .compare_exchange_weak(old, new, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }

    #[inline]
    fn pop_index(&self, stack: &AtomicU64) -> Option<u32> {
        loop {
            let old = stack.load(Ordering::Acquire);
            let (idx, old_tag) = Self::unpack(old);

            if idx == NULL_INDEX {
                return None;
            }

            let next = unsafe {
                self.nodes
                    .get_unchecked(idx as usize)
                    .next
                    .load(Ordering::Acquire)
            };

            let new = Self::pack(next, old_tag.wrapping_add(1));

            if stack
                .compare_exchange_weak(old, new, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(idx);
            }
        }
    }

    #[inline]
    fn take_all_indices(&self) -> u32 {
        loop {
            let old = self.head.load(Ordering::Acquire);
            let (_, old_tag) = Self::unpack(old);
            let new = Self::pack(NULL_INDEX, old_tag.wrapping_add(1));

            if self
                .head
                .compare_exchange_weak(old, new, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let (idx, _) = Self::unpack(old);
                return idx;
            }
        }
    }

    #[inline]
    const fn pack(idx: u32, tag: u32) -> u64 {
        ((tag as u64) << 32) | idx as u64
    }

    #[inline]
    const fn unpack(value: u64) -> (u32, u32) {
        (value as u32, (value >> 32) as u32)
    }
}

impl<T> Drop for BoundedTreiberStack<T> {
    fn drop(&mut self) {
        while self.pop().is_some() {}
    }
}
