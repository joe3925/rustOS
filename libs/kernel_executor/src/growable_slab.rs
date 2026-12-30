use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ptr::{from_ref, null, null_mut};
use core::sync::atomic::AtomicPtr;
use crate::platform::{ExecutorPlatform, ExecutorThreadLocal, SlabCacheEntry, with_executor_local};
use crate::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub(crate) const SLAB_GENERATION_BITS: u32 = 29;
pub(crate) const SLAB_GENERATION_MASK: u32 = (1 << SLAB_GENERATION_BITS) - 1;
// Keep the eagerly allocated per-shard chunk table bounded while allowing the
// executor to hold well over one million resident tasks with its default shards.
pub(crate) const MAX_LOCAL_SLOTS: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlabHandle {
    pub shard: u8,
    pub local_index: u32,
    pub generation: u32,
}

#[repr(C, align(64))]
struct StableSlot<T> {
    value: UnsafeCell<T>,
    state: AtomicU32,
}

unsafe impl<T: Send> Send for StableSlot<T> {}
unsafe impl<T: Send + Sync> Sync for StableSlot<T> {}

impl<T> StableSlot<T> {
    fn new(value: T) -> Self {
        Self {
            state: AtomicU32::new(0),
            value: UnsafeCell::new(value),
        }
    }
}

struct SlabChunk<T> {
    free_bitmap: Box<[AtomicU64]>,
    slots: Box<[StableSlot<T>]>,
}

impl<T> SlabChunk<T> {
    fn new<F>(num_slots: usize, init: &F) -> Self
    where
        F: Fn() -> T,
    {
        let words = num_slots.div_ceil(64);
        let mut bitmap = Vec::with_capacity(words);
        for word in 0..words {
            let remaining = num_slots.saturating_sub(word * 64).min(64);
            let mask = if remaining == 64 {
                u64::MAX
            } else {
                (1u64 << remaining) - 1
            };
            bitmap.push(AtomicU64::new(mask));
        }

        let mut slots = Vec::with_capacity(num_slots);
        for _ in 0..num_slots {
            slots.push(StableSlot::new(init()));
        }
        Self {
            free_bitmap: bitmap.into_boxed_slice(),
            slots: slots.into_boxed_slice(),
        }
    }
}

pub(crate) struct SlabBatch<'a, T> {
    word: &'a AtomicU64,
    slots: &'a [StableSlot<T>],
    mask: u64,
    base: u32,
    shard: u8,
}

impl<T> Iterator for SlabBatch<'_, T> {
    type Item = SlabCacheEntry;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.mask == 0 {
            return None;
        }
        let bit = self.mask.trailing_zeros();
        self.mask &= self.mask - 1;
        let slot = &self.slots[bit as usize];
        Some(SlabCacheEntry {
            handle: SlabHandle {
                shard: self.shard,
                local_index: self.base + bit,
                generation: slot.state.load(Ordering::Relaxed) >> 1,
            },
            slot: from_ref(slot).cast(),
        })
    }
}

impl<T> Drop for SlabBatch<'_, T> {
    fn drop(&mut self) {
        if self.mask != 0 {
            self.word.fetch_or(self.mask, Ordering::Release);
        }
    }
}

struct SlabShard<T> {
    slots_per_chunk: usize,
    chunks: Box<[AtomicPtr<SlabChunk<T>>]>,
    published_chunks: AtomicUsize,
    alloc_hint: AtomicUsize,
    init: fn() -> T,
}

unsafe impl<T: Send> Send for SlabShard<T> {}
unsafe impl<T: Send + Sync> Sync for SlabShard<T> {}

impl<T> SlabShard<T> {
    fn new(slots_per_chunk: usize, max_chunks: usize, init: fn() -> T) -> Self {
        let max_chunks = max_chunks.min(MAX_LOCAL_SLOTS / slots_per_chunk).max(1);
        let mut chunks = Vec::with_capacity(max_chunks);
        for _ in 0..max_chunks {
            chunks.push(AtomicPtr::new(null_mut()));
        }
        let shard = Self {
            slots_per_chunk,
            chunks: chunks.into_boxed_slice(),
            published_chunks: AtomicUsize::new(0),
            alloc_hint: AtomicUsize::new(0),
            init,
        };
        let _ = shard.grow_chunk();
        shard
    }

    fn grow_chunk(&self) -> bool {
        let published = self.published_chunks.load(Ordering::Acquire);
        if published >= self.chunks.len() {
            return false;
        }
        let raw = Box::into_raw(Box::new(SlabChunk::new(self.slots_per_chunk, &self.init)));
        match self.chunks[published].compare_exchange(
            null_mut(),
            raw,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                let _ = self.published_chunks.compare_exchange(
                    published,
                    published + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
            Err(_) => {
                unsafe { drop(Box::from_raw(raw)) };
                if !self.chunks[published].load(Ordering::Acquire).is_null() {
                    let _ = self.published_chunks.compare_exchange(
                        published,
                        published + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                }
            }
        }
        true
    }

    #[inline(always)]
    fn reserve_batch(&self, shard: u8, limit: usize) -> Option<SlabBatch<'_, T>> {
        loop {
            let published = self.published_chunks.load(Ordering::Acquire);
            let words_per_chunk = self.slots_per_chunk.div_ceil(64);
            let total_words = published * words_per_chunk;
            let hint = self.alloc_hint.load(Ordering::Relaxed).min(total_words);
            for offset in 0..total_words {
                let index = hint + offset;
                let global_word = if index < total_words { index } else { index - total_words };
                let (chunk_index, local_word) = if global_word < words_per_chunk {
                    (0, global_word)
                } else {
                    (global_word / words_per_chunk, global_word % words_per_chunk)
                };
                let chunk_ptr = self.chunks[chunk_index].load(Ordering::Acquire);
                if chunk_ptr.is_null() {
                    continue;
                }
                let chunk = unsafe { &*chunk_ptr };
                let word = &chunk.free_bitmap[local_word];
                let mut bits = word.load(Ordering::Relaxed);
                while bits != 0 {
                    let mut remaining = bits;
                    for _ in 0..limit {
                        if remaining == 0 {
                            break;
                        }
                        remaining &= remaining - 1;
                    }
                    match word.compare_exchange_weak(
                        bits,
                        remaining,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => {
                            let next = global_word + usize::from(remaining == 0);
                            self.alloc_hint.store(next, Ordering::Relaxed);
                            let first = local_word * 64;
                            return Some(SlabBatch {
                                word,
                                slots: &chunk.slots[first..],
                                mask: bits ^ remaining,
                                base: (chunk_index * self.slots_per_chunk + first) as u32,
                                shard,
                            });
                        }
                        Err(actual) => bits = actual,
                    }
                }
            }
            if !self.grow_chunk() {
                return None;
            }
        }
    }

    fn cached_slot(&self, handle: SlabHandle) -> Option<&StableSlot<T>> {
        let index = handle.local_index as usize;
        let chunk_index = index / self.slots_per_chunk;
        let local = index % self.slots_per_chunk;
        if chunk_index >= self.published_chunks.load(Ordering::Acquire) {
            return None;
        }
        let chunk = self.chunks[chunk_index].load(Ordering::Acquire);
        if chunk.is_null() {
            return None;
        }
        Some(unsafe { &(*chunk).slots[local] })
    }

    fn slot(&self, handle: SlabHandle) -> Option<&StableSlot<T>> {
        if handle.generation > SLAB_GENERATION_MASK {
            return None;
        }
        let slot = self.cached_slot(handle)?;
        if slot.state.load(Ordering::Acquire) != (handle.generation << 1) | 1 {
            return None;
        }
        Some(slot)
    }

    unsafe fn release(&self, handle: SlabHandle) -> bool {
        unsafe {
            let Some(slot) = self.slot(handle) else {
                return false;
            };
            if slot
                .state
                .compare_exchange(
                    (handle.generation << 1) | 1,
                    handle.generation << 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                return false;
            }
            let index = handle.local_index as usize;
            let chunk_index = index / self.slots_per_chunk;
            let local = index % self.slots_per_chunk;
            let chunk = &*self.chunks[chunk_index].load(Ordering::Acquire);
            chunk.free_bitmap[local / 64].fetch_or(1u64 << (local % 64), Ordering::Release);
            self.alloc_hint.store(chunk_index * self.slots_per_chunk.div_ceil(64) + local / 64, Ordering::Relaxed);
            true
        }
    }
}

impl<T> Drop for SlabShard<T> {
    fn drop(&mut self) {
        for chunk in self.chunks.iter() {
            let raw = chunk.load(Ordering::Relaxed);
            if !raw.is_null() {
                unsafe { drop(Box::from_raw(raw)) };
            }
        }
    }
}

pub struct GrowableSlab<T, E: ExecutorPlatform> {
    _platform: PhantomData<fn() -> E>,
    shards: Box<[SlabShard<T>]>,
    shard_hint: AtomicUsize,
}

unsafe impl<T: Send, E: ExecutorPlatform> Send for GrowableSlab<T, E> {}
unsafe impl<T: Send + Sync, E: ExecutorPlatform> Sync for GrowableSlab<T, E> {}

impl<T, E: ExecutorPlatform> GrowableSlab<T, E> {
    pub fn new(
        shard_count: usize,
        slots_per_chunk: usize,
        max_chunks_per_shard: usize,
        init: fn() -> T,
    ) -> Self {
        let shard_count = shard_count.clamp(1, u8::MAX as usize + 1);
        let slots_per_chunk = slots_per_chunk.clamp(1, MAX_LOCAL_SLOTS);
        let mut shards = Vec::with_capacity(shard_count);
        for _ in 0..shard_count {
            shards.push(SlabShard::new(slots_per_chunk, max_chunks_per_shard, init));
        }
        Self {
            _platform: PhantomData,
            shards: shards.into_boxed_slice(),
            shard_hint: AtomicUsize::new(0),
        }
    }

    pub fn reserve(&self) -> Option<SlabHandle> {
        let start = if E::in_interrupt_context() {
            self.shard_hint.fetch_add(1, Ordering::Relaxed) % self.shards.len()
        } else {
            with_executor_local::<E, _>(|tls| {
                let hint = tls.allocation_cursor.get();
                tls.allocation_cursor.set(hint.wrapping_add(1));
                hint % self.shards.len()
            })
        };
        for offset in 0..self.shards.len() {
            let shard = (start + offset) % self.shards.len();
            if let Some(mut batch) = self.shards[shard].reserve_batch(shard as u8, 1) {
                let entry = batch.next().unwrap();
                return Some(unsafe { self.activate_entry(entry) }.0);
            }
        }
        None
    }

    #[inline(always)]
    pub(crate) unsafe fn reserve_cached(
        &self,
        tls: &ExecutorThreadLocal<E>,
        cache_index: usize,
        limit: usize,
    ) -> Option<(SlabHandle, &T)> {
        let uncached = || {
            let entry = self.reserve_batch(tls, 1)?.next()?;
            Some(unsafe { self.activate_entry(entry) })
        };
        debug_assert!(!E::in_interrupt_context());
        if tls.batch.get().is_null() {
            return uncached();
        }
        let mut caches = tls.caches.borrow_mut();
        let cache = &mut caches[cache_index];
        let owner = self as *const Self as *const ();
        if cache.owner.is_null() {
            cache.owner = owner;
            cache.flush = Some(Self::return_cached_batch);
        } else if cache.owner != owner {
            return uncached();
        }
        if cache.len == 0 {
            for entry in self.reserve_batch(tls, limit)? {
                cache.entries[cache.len] = entry;
                cache.len += 1;
            }
        }
        cache.len -= 1;
        Some(unsafe { self.activate_entry(cache.entries[cache.len]) })
    }

    #[inline(always)]
    pub(crate) fn reserve_batch(
        &self,
        tls: &ExecutorThreadLocal<E>,
        limit: usize,
    ) -> Option<SlabBatch<'_, T>> {
        debug_assert!(limit != 0);
        let shard_count = self.shards.len();
        let hint = tls.allocation_cursor.get();
        let mut shard = if hint < shard_count { hint } else { hint % shard_count };
        for _ in 0..shard_count {
            if let Some(batch) = self.shards[shard].reserve_batch(shard as u8, limit) {
                let next = shard + 1;
                tls.allocation_cursor.set(if next == shard_count { 0 } else { next });
                return Some(batch);
            }
            shard += 1;
            if shard == shard_count {
                shard = 0;
            }
        }
        None
    }

    #[inline(always)]
    pub(crate) unsafe fn activate_entry(&self, entry: SlabCacheEntry) -> (SlabHandle, &T) {
        let handle = entry.handle;
        let slot = unsafe { &*entry.slot.cast::<StableSlot<T>>() };
        let generation = (handle.generation + 1) & SLAB_GENERATION_MASK;
        slot.state.store((generation << 1) | 1, Ordering::Release);
        (SlabHandle { generation, ..handle }, unsafe { &*slot.value.get() })
    }

    pub(crate) unsafe fn release_cached(
        &self,
        handle: SlabHandle,
        cache_index: usize,
        limit: usize,
    ) -> bool {
        if E::in_interrupt_context() {
            return unsafe { self.release(handle) };
        }
        with_executor_local::<E, _>(|tls| {
            if tls.batch.get().is_null() {
                return unsafe { self.release(handle) };
            }
            let mut caches = tls.caches.borrow_mut();
            let cache = &mut caches[cache_index];
            let owner = self as *const Self as *const ();
            if !cache.owner.is_null() && cache.owner != owner {
                return unsafe { self.release(handle) };
            }
            let Some(shard) = self.shards.get(handle.shard as usize) else {
                return false;
            };
            let Some(slot) = shard.slot(handle) else {
                return false;
            };
            if slot
                .state
                .compare_exchange(
                    (handle.generation << 1) | 1,
                    handle.generation << 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                return false;
            }
            cache.owner = owner;
            cache.flush = Some(Self::return_cached_batch);
            if cache.len == limit {
                unsafe { Self::return_cached_batch(owner, &mut cache.entries[..cache.len]) };
                cache.len = 0;
            }
            let index = cache.len;
            cache.entries[index] = SlabCacheEntry {
                handle,
                slot: from_ref(slot).cast(),
            };
            cache.len = index + 1;
            true
        })
    }

    unsafe fn return_cached_batch(owner: *const (), entries: &mut [SlabCacheEntry]) {
        let slab = unsafe { &*owner.cast::<Self>() };
        for index in 0..entries.len() {
            if entries[index].slot.is_null() {
                continue;
            }
            let handle = entries[index].handle;
            entries[index].slot = null();
            let shard = &slab.shards[handle.shard as usize];
            let local = handle.local_index as usize;
            let chunk_index = local / shard.slots_per_chunk;
            let word = (local % shard.slots_per_chunk) / 64;
            let mut mask = 1u64 << (local % shard.slots_per_chunk % 64);
            for other in &mut entries[index + 1..] {
                if !other.slot.is_null() {
                    let candidate = other.handle;
                    let candidate_local = candidate.local_index as usize;
                    if candidate.shard == handle.shard
                        && candidate_local / shard.slots_per_chunk == chunk_index
                        && (candidate_local % shard.slots_per_chunk) / 64 == word
                    {
                        mask |= 1u64 << (candidate_local % shard.slots_per_chunk % 64);
                        other.slot = null();
                    }
                }
            }
            let chunk = unsafe { &*shard.chunks[chunk_index].load(Ordering::Acquire) };
            chunk.free_bitmap[word].fetch_or(mask, Ordering::Release);
        }
    }

    pub(crate) fn lookup(
        &self,
        shard: u8,
        local_index: u32,
        generation: Option<u32>,
    ) -> Option<(SlabHandle, &T)> {
        let mut handle = SlabHandle { shard, local_index, generation: 0 };
        let slot = self.shards.get(shard as usize)?.cached_slot(handle)?;
        let state = slot.state.load(Ordering::Acquire);
        if state & 1 == 0 || generation.is_some_and(|expected| expected != state >> 1) {
            return None;
        }
        handle.generation = state >> 1;
        Some((handle, unsafe { &*slot.value.get() }))
    }

    pub fn get(&self, handle: SlabHandle) -> Option<&T> {
        let (_, slot) = self.lookup(handle.shard, handle.local_index, Some(handle.generation))?;
        Some(slot)
    }

    pub(crate) unsafe fn renew(&self, handle: SlabHandle) -> (SlabHandle, &T) {
        let slot = self.shards[handle.shard as usize].slot(handle).expect("invalid retained task slot");
        let generation = (handle.generation + 1) & SLAB_GENERATION_MASK;
        slot.state.store((generation << 1) | 1, Ordering::Release);
        (SlabHandle { generation, ..handle }, unsafe { &*slot.value.get() })
    }

    pub unsafe fn get_mut_ptr(&self, handle: SlabHandle) -> Option<*mut T> {
        let shard = self.shards.get(handle.shard as usize)?;
        let slot = shard.slot(handle)?;
        Some(slot.value.get())
    }

    pub unsafe fn release(&self, handle: SlabHandle) -> bool {
        unsafe {
            let Some(shard) = self.shards.get(handle.shard as usize) else {
                return false;
            };
            shard.release(handle)
        }
    }

    pub(crate) fn scan_slots(
        &self,
        cursor: &mut [usize; 3],
        remaining: &mut usize,
        mut visit: impl FnMut(SlabHandle, &T),
    ) -> bool
    where
        T: Sync,
    {
        while cursor[0] < self.shards.len() {
            let shard = &self.shards[cursor[0]];
            if cursor[1] >= shard.published_chunks.load(Ordering::Acquire) {
                cursor[0] += 1;
                cursor[1] = 0;
                cursor[2] = 0;
                continue;
            }
            let chunk = unsafe { &*shard.chunks[cursor[1]].load(Ordering::Acquire) };
            if cursor[2] == chunk.slots.len() {
                cursor[1] += 1;
                cursor[2] = 0;
                continue;
            }
            if *remaining == 0 {
                return false;
            }
            let start = cursor[2];
            let offset = start % 64;
            let count = (64 - offset).min(chunk.slots.len() - start).min(*remaining);
            let free = chunk.free_bitmap[start / 64].load(Ordering::Acquire);
            let mut reserved = (!free >> offset) & (u64::MAX >> (64 - count));
            cursor[2] += count;
            *remaining -= count;
            while reserved != 0 {
                let index = start + reserved.trailing_zeros() as usize;
                reserved &= reserved - 1;
                let slot = &chunk.slots[index];
                let state = slot.state.load(Ordering::Acquire);
                if state & 1 != 0 {
                    visit(
                        SlabHandle {
                            shard: cursor[0] as u8,
                            local_index: (cursor[1] * shard.slots_per_chunk + index) as u32,
                            generation: state >> 1,
                        },
                        unsafe { &*slot.value.get() },
                    );
                }
            }
        }
        true
    }

    pub fn capacity(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.published_chunks.load(Ordering::Acquire) * shard.slots_per_chunk)
            .sum()
    }
}

#[cfg(all(test, not(any(loom, feature = "loom"))))]
mod tests {
    use alloc::vec::Vec;
    use crate::test_support::TestExecutorPlatform;
    use std::thread;
    use std::sync::{Arc, Mutex};
    use super::GrowableSlab;

    fn zero() -> usize {
        0
    }

    #[test]
    fn grows_preserves_addresses_reuses_and_rejects_stale_handles() {
        let slab = GrowableSlab::<_, TestExecutorPlatform>::new(1, 2, 4, zero);
        let first = slab.reserve().unwrap();
        let first_ptr = slab.get(first).unwrap() as *const usize;
        let second = slab.reserve().unwrap();
        let third = slab.reserve().unwrap();
        assert!(slab.capacity() >= 4);
        assert_eq!(first_ptr, slab.get(first).unwrap() as *const usize);

        unsafe {
            assert!(slab.release(second));
        }
        assert!(slab.get(second).is_none());
        let reused = slab.reserve().unwrap();
        assert_eq!(reused.local_index, second.local_index);
        assert_ne!(reused.generation, second.generation);
        assert!(slab.get(second).is_none());

        unsafe {
            assert!(slab.release(first));
            assert!(slab.release(third));
            assert!(slab.release(reused));
        }
    }

    #[test]
    fn concurrent_growth_publishes_initialized_slots() {
        let slab = Arc::new(
            GrowableSlab::<_, TestExecutorPlatform>::new(2, 2, 32, zero),
        );
        let handles = Arc::new(Mutex::new(Vec::new()));
        thread::scope(|scope| {
            for _ in 0..8 {
                let slab = slab.clone();
                let handles = handles.clone();
                scope.spawn(move || {
                    for _ in 0..8 {
                        let handle = slab.reserve().expect("concurrent slab exhausted");
                        assert_eq!(*slab.get(handle).expect("slot published before init"), 0);
                        handles.lock().unwrap().push(handle);
                    }
                });
            }
        });
        let handles = handles.lock().unwrap();
        assert_eq!(handles.len(), 64);
        for handle in handles.iter().copied() {
            unsafe {
                assert!(slab.release(handle));
            }
        }
    }
}
