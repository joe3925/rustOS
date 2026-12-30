use kernel_sync::completion::TaskToken;
use core::hint::{cold_path, spin_loop};
use core::ptr::eq;
use crate::future_allocation::FutureAllocation;
use crate::global_async::GlobalAsyncExecutor;
use crate::growable_slab::{GrowableSlab, MAX_LOCAL_SLOTS, SLAB_GENERATION_MASK, SlabHandle};
use crate::platform::{ExecutorPlatform, ExecutorThreadLocal, with_executor_local};
use crate::sync::atomic::{AtomicUsize, Ordering};
use super::config::SlabConfig;
use super::constants::NUM_SHARDS;
use super::ptr::{decode_slab_task_ptr, encode_slab_task_ptr};
use super::slot::TaskSlot;
use super::super::operations::PortTaskGroup;
use super::super::task::{STATE_COMPLETED, STATE_IDLE};

const GEN_SHIFT: u32 = 16;
const REF_MASK: u32 = 0xFFFF;
const GEN_MASK: u32 = SLAB_GENERATION_MASK;

#[inline]
fn pack_gen_ref(generation: u32, ref_count: u32) -> u64 {
    (((generation & GEN_MASK) as u64) << GEN_SHIFT) | (ref_count & REF_MASK) as u64
}

#[inline]
fn unpack_gen(packed: u64) -> u32 {
    ((packed >> GEN_SHIFT) as u32) & GEN_MASK
}

#[inline]
fn unpack_ref(packed: u64) -> u32 {
    packed as u32 & REF_MASK
}

impl TaskSlot {
    pub(crate) fn arm_caller(&self, generation: u32) {
        let _ = self.gen_ref.compare_exchange(
            pack_gen_ref(generation, 0),
            pack_gen_ref(generation, 2),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

pub struct TaskTable<E: ExecutorPlatform> {
    pub(crate) slab: GrowableSlab<TaskSlot, E>,
    retired_head: AtomicUsize,
}

impl<E: ExecutorPlatform> TaskTable<E> {
    fn new(config: SlabConfig) -> Self {
        let max_chunks = MAX_LOCAL_SLOTS / config.slots_per_chunk;
        Self {
            slab: GrowableSlab::new(
                NUM_SHARDS,
                config.slots_per_chunk,
                max_chunks,
                TaskSlot::new,
            ),
            retired_head: AtomicUsize::new(0),
        }
    }

    pub fn allocate(&self) -> Option<SlotHandle> {
        if E::in_interrupt_context() {
            self.allocate_with_refs::<false>(1, None).map(|(handle, _)| handle)
        } else {
            with_executor_local::<E, _>(|local| {
                self.allocate_with_refs::<false>(1, Some(local)).map(|(handle, _)| handle)
            })
        }
    }

    #[inline(always)]
    pub(crate) fn allocate_with_refs<const GLOBAL: bool>(
        &self,
        refs: u32,
        local: Option<&ExecutorThreadLocal<E>>,
    ) -> Option<(SlotHandle, &TaskSlot)> {
        assert!(refs <= REF_MASK);
        let (handle, slot) = if local.is_some()
            && (GLOBAL
                || GlobalAsyncExecutor::<E>::global()
                    .task_table
                    .get()
                    .is_some_and(|table| eq(table, self)))
        {
            unsafe { self.slab.reserve_cached(local.unwrap(), 0, 8) }
        } else {
            self.slab.reserve().and_then(|handle| self.slab.get(handle).map(|slot| (handle, slot)))
        }?;
        Some(unsafe { Self::activate(handle, slot, refs) })
    }

    #[inline(always)]
    pub(crate) unsafe fn activate(
        handle: SlabHandle,
        slot: &TaskSlot,
        refs: u32,
    ) -> (SlotHandle, &TaskSlot) {
        slot.task_id.store(
            encode_slab_task_ptr(handle.shard, handle.local_index, handle.generation) as u64,
            Ordering::Relaxed,
        );
        slot.gen_ref
            .store(pack_gen_ref(handle.generation, refs), Ordering::Release);
        (SlotHandle { handle }, slot)
    }

    #[inline(always)]
    pub(crate) unsafe fn finish_caller(
        &'static self,
        handle: SlotHandle,
        slot: &'static TaskSlot,
        cache: &mut Option<(SlabHandle, FutureAllocation, &'static TaskSlot)>,
        group: &PortTaskGroup,
    ) {
        if slot.gen_ref.load(Ordering::Acquire) == pack_gen_ref(handle.handle.generation, 0) {
            slot.state.store(STATE_IDLE, Ordering::Relaxed);
            return;
        }
        if slot.port_owner.load(Ordering::Relaxed) != 0 {
            group.retire(slot);
        }
        let (_, allocation, _) = cache.take().unwrap();
        slot.state.store(STATE_COMPLETED, Ordering::Release);
        let previous = slot.gen_ref.fetch_sub(2, Ordering::AcqRel);
        debug_assert_eq!(unpack_gen(previous), handle.handle.generation);
        debug_assert!(unpack_ref(previous) >= 2);
        if unpack_ref(previous) == 2 {
            slot.release_last_ref();
            let (fresh, slot) = unsafe { self.slab.renew(handle.handle) };
            unsafe { Self::activate(fresh, slot, 0) };
            *cache = Some((fresh, allocation, slot));
        } else {
            unsafe { allocation.release() };
        }
    }

    #[inline]
    fn make_handle(&self, shard: usize, local: usize, generation: u32) -> Option<SlabHandle> {
        if shard >= NUM_SHARDS || local > u32::MAX as usize {
            return None;
        }
        Some(SlabHandle {
            shard: shard as u8,
            local_index: local as u32,
            generation: generation & GEN_MASK,
        })
    }

    #[inline]
    pub(crate) fn get_slot(
        &self,
        shard_idx: usize,
        local_idx: usize,
        expected_gen: u32,
    ) -> Option<&TaskSlot> {
        let handle = self.make_handle(shard_idx, local_idx, expected_gen)?;
        let slot = self.slab.get(handle)?;
        let packed = slot.gen_ref.load(Ordering::Acquire);
        (unpack_gen(packed) == (expected_gen & GEN_MASK)).then_some(slot)
    }

    pub(crate) fn increment_ref(
        &self,
        shard_idx: usize,
        local_idx: usize,
        expected_gen: u32,
    ) -> bool {
        let Some(slot) = self.get_slot(shard_idx, local_idx, expected_gen) else {
            return false;
        };
        self.increment_slot_ref(slot, expected_gen)
    }

    pub(crate) fn increment_slot_ref(&self, slot: &TaskSlot, expected_gen: u32) -> bool {
        let expected_gen = expected_gen & GEN_MASK;
        loop {
            let current = slot.gen_ref.load(Ordering::Acquire);
            if unpack_gen(current) != expected_gen {
                return false;
            }
            let refs = unpack_ref(current);
            if refs == 0 || refs == REF_MASK {
                return false;
            }
            match slot.gen_ref.compare_exchange(
                current,
                pack_gen_ref(expected_gen, refs + 1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) if unpack_gen(next) != expected_gen => return false,
                Err(_) => spin_loop(),
            }
        }
    }

    pub(crate) fn decrement_ref<const RECLAIM: bool>(
        &self,
        shard_idx: usize,
        local_idx: usize,
        expected_gen: u32,
    ) {
        self.decrement_refs::<RECLAIM>(shard_idx, local_idx, expected_gen, 1);
    }

    pub(crate) fn decrement_refs<const RECLAIM: bool>(
        &self,
        shard_idx: usize,
        local_idx: usize,
        expected_gen: u32,
        count: u32,
    ) {
        let Some(handle) = self.make_handle(shard_idx, local_idx, expected_gen) else {
            return;
        };
        let Some(slot) = self.slab.get(handle) else {
            return;
        };
        let expected_gen = expected_gen & GEN_MASK;
        loop {
            let current = slot.gen_ref.load(Ordering::Acquire);
            if unpack_gen(current) != expected_gen {
                return;
            }
            let refs = unpack_ref(current);
            if refs < count {
                return;
            }
            match slot.gen_ref.compare_exchange(
                current,
                pack_gen_ref(expected_gen, refs - count),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if refs == count {
                        if RECLAIM {
                            self.release_slot(handle, slot);
                        } else {
                            let retired = encode_slab_task_ptr(
                                handle.shard,
                                handle.local_index,
                                handle.generation,
                            ) + 1;
                            let mut head = self.retired_head.load(Ordering::Relaxed);
                            loop {
                                slot.retired_next.store(head, Ordering::Relaxed);
                                match self.retired_head.compare_exchange(
                                    head,
                                    retired,
                                    Ordering::Release,
                                    Ordering::Relaxed,
                                ) {
                                    Ok(_) => {
                                        if head == 0 {
                                            GlobalAsyncExecutor::<E>::global().try_schedule::<true>();
                                        }
                                        break;
                                    }
                                    Err(actual) => head = actual,
                                }
                            }
                        }
                    }
                    return;
                }
                Err(next) if unpack_gen(next) != expected_gen => return,
                Err(_) => spin_loop(),
            }
        }
    }

    #[inline]
    pub(crate) unsafe fn decrement_owned_refs(
        &self,
        slot: &TaskSlot,
        shard_idx: usize,
        local_idx: usize,
        generation: u32,
        count: u32,
    ) {
        let previous = slot.gen_ref.fetch_sub(u64::from(count), Ordering::AcqRel);
        debug_assert!(count != 0 && unpack_ref(previous) >= count);
        debug_assert_eq!(unpack_gen(previous), generation & GEN_MASK);
        if unpack_ref(previous) == count {
            self.release_slot(
                SlabHandle {
                    shard: shard_idx as u8,
                    local_index: local_idx as u32,
                    generation: generation & GEN_MASK,
                },
                slot,
            );
        }
    }

    fn release_slot(&self, handle: SlabHandle, slot: &TaskSlot) {
        slot.release_last_ref();
        if slot.port_keys_exhausted() {
            return;
        }
        unsafe {
            if GlobalAsyncExecutor::<E>::global().task_table
                .get()
                .is_some_and(|table| eq(table, self))
            {
                let _ = self.slab.release_cached(handle, 0, 8);
            } else {
                let _ = self.slab.release(handle);
            }
        }
    }

    pub(crate) fn has_retired(&self) -> bool {
        self.retired_head.load(Ordering::Acquire) != 0
    }

    #[cfg_attr(irq_check, irq::forbidden)]
    pub(crate) fn drain_retired(&self) {
        if !self.has_retired() {
            return;
        }
        cold_path();
        let mut retired = self.retired_head.swap(0, Ordering::Acquire);
        while retired != 0 {
            let (shard, local, generation) =
                decode_slab_task_ptr(retired - 1).expect("invalid retired task");
            let handle = self
                .make_handle(shard, local, generation)
                .expect("invalid retired task handle");
            let slot = self
                .slab
                .get(handle)
                .expect("retired task slot disappeared");
            retired = slot.retired_next.load(Ordering::Relaxed);
            self.release_slot(handle, slot);
        }
    }

    pub fn capacity(&self) -> usize {
        self.slab.capacity()
    }
}

pub struct SlotHandle {
    pub(crate) handle: SlabHandle,
}

impl SlotHandle {
    #[inline]
    pub fn token(&self) -> TaskToken {
        TaskToken::from_raw(encode_slab_task_ptr(
            self.handle.shard,
            self.handle.local_index,
            self.handle.generation,
        )).expect("invalid task token")
    }

    #[inline]
    pub fn indices(&self) -> (usize, usize, u32) {
        (
            self.handle.shard as usize,
            self.handle.local_index as usize,
            self.handle.generation,
        )
    }
}

#[cfg_attr(irq_check, irq::forbidden)]
pub fn init_task_table<E: ExecutorPlatform>(config: SlabConfig) {
    GlobalAsyncExecutor::<E>::global()
        .task_table
        .call_once(|| TaskTable::<E>::new(config));
}

pub fn get_task_table<E: ExecutorPlatform>() -> &'static TaskTable<E> {
    GlobalAsyncExecutor::<E>::global().task_table
        .get()
        .expect("task table not initialized")
}
