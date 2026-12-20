use super::construction::{build_backing_into, build_virtual_backing_from_iter, validate_dma_mapping_layout, validate_snapshot};
use super::descriptors::{DmaRecord, DmaRecordPayload};
use super::*;
use crate::memory::KernelMapping;
use crate::radix_map::{RadixMap, RadixMapError};
use core::iter::once;
use core::mem::forget;
use core::sync::atomic::AtomicBool;
use ptr::read;

const LEASE_FREE: u8 = 0;
const LEASE_ACTIVE: u8 = 1;
const LEASE_RELEASING: u8 = 2;
const LEASE_RESERVED: u8 = 3;
const ACCESS_TO_DEVICE: u8 = 1;
const ACCESS_FROM_DEVICE: u8 = 2;
const ACCESS_BIDIRECTIONAL: u8 = 3;
pub(super) const NO_DMA_RECORD: usize = usize::MAX;

pub(super) struct RetainedDmaRecord<'a> {
    record: &'a DmaRecord,
    index: usize,
}

impl RetainedDmaRecord<'_> {
    pub(super) fn into_lease(self) -> usize {
        let index = self.index;
        forget(self);
        index
    }

    pub(super) fn recover_mapping(self) -> DmaMappedBuffer {
        let record = self.record;
        forget(self);
        record.release().expect("unpublished DMA mapping had multiple owners")
    }

    fn snapshot(&self) -> (usize, usize, IoBufferDmaMappingLayout, DmaDeviceHandle) {
        let payload = unsafe { self.record.payload() };
        (
            payload.mapped_start, payload.mapped_len, payload.mapping.layout(),
            DmaDeviceHandle(Arc::as_ptr(&payload.mapping.mapped_by) as u64),
        )
    }
}

impl Drop for RetainedDmaRecord<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(context) = self.record.release() {
            let _ = context.unmap();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LeaseChunkRange {
    pub(super) first: usize,
    pub(super) count: usize,
}

#[derive(Clone, Copy)]
pub(super) enum BackingMemory<'data> {
    Pinned { writable: bool },
    /// No CPU-addressable backing is available through this object.
    /// Used for physical-only buffers described by frames/extents.
    None,

    /// A single contiguous read-only virtual buffer.
    /// Allows reconstructing `&[u8]` for valid leased ranges.
    SingleRead {
        ptr: usize,
        len: usize,
        _data: PhantomData<&'data [u8]>,
    },

    /// A single contiguous writable virtual buffer.
    /// Allows reconstructing `&[u8]` and `&mut [u8]` for valid leased ranges.
    SingleWrite {
        ptr: usize,
        len: usize,
        _data: PhantomData<&'data mut [u8]>,
    },

    /// Multiple read-only virtual segments.
    /// The segment pointers are represented through extents/frames, not stored here.
    SegmentedRead(PhantomData<&'data [u8]>),

    /// Multiple writable virtual segments.
    /// The segment pointers are represented through extents/frames, not stored here.
    SegmentedWrite(PhantomData<&'data mut [u8]>),
}

pub struct IoBufferBackingScratch {
    extents: Vec<IoBufferExtent>,
    frames: Vec<PhysicalFrameExtent>,
    leases: Box<[LeaseSlot]>,
    dma_records: Vec<DmaRecord>,
    overlap: Option<RadixMap>,
}

impl Default for IoBufferBackingScratch {
    fn default() -> Self {
        Self {
            extents: Vec::new(),
            frames: Vec::new(),
            leases: Vec::<LeaseSlot>::new().into_boxed_slice(),
            dma_records: Vec::new(),
            overlap: None,
        }
    }
}

impl IoBufferBackingScratch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(config: IoBufferBackingConfig) -> Result<Self, IoBufferError> {
        let mut scratch = Self::new();
        scratch.ensure_capacity(config)?;
        Ok(scratch)
    }

    pub fn clear(&mut self) {
        self.extents.clear();
        self.frames.clear();

        for slot in self.leases.iter_mut() {
            *slot = LeaseSlot::free();
        }

        for record in self.dma_records.iter_mut() {
            *record = DmaRecord::empty();
        }
    }

    pub fn ensure_capacity(&mut self, config: IoBufferBackingConfig) -> Result<(), IoBufferError> {
        validate_overlap_granularity(config.overlap_granularity)?;
        if self.leases.len() < config.lease_capacity {
            let mut leases = Vec::new();
            leases
                .try_reserve_exact(config.lease_capacity)
                .map_err(|_| IoBufferError::AllocationFailed)?;

            for _ in 0..config.lease_capacity {
                leases.push(LeaseSlot::free());
            }

            self.leases = leases.into_boxed_slice();
        }

        if self.dma_records.len() < config.dma_record_capacity {
            if self.dma_records.capacity() < config.dma_record_capacity {
                self.dma_records
                    .try_reserve_exact(config.dma_record_capacity - self.dma_records.len())
                    .map_err(|_| IoBufferError::AllocationFailed)?;
            }

            while self.dma_records.len() < config.dma_record_capacity {
                self.dma_records.push(DmaRecord::empty());
            }
        }

        Ok(())
    }
}

pub(super) struct LeaseSlot {
    state: AtomicU8,
    generation: AtomicU32,
    first_chunk: AtomicUsize,
    chunk_count: AtomicUsize,
    access: AtomicU8,
    dma_record: AtomicUsize,
}

impl LeaseSlot {
    fn free() -> Self {
        Self {
            state: AtomicU8::new(LEASE_FREE),
            generation: AtomicU32::new(1),
            first_chunk: AtomicUsize::new(0),
            chunk_count: AtomicUsize::new(0),
            access: AtomicU8::new(0),
            dma_record: AtomicUsize::new(NO_DMA_RECORD),
        }
    }

    pub(super) fn snapshot(&self) -> Option<LeaseSlotSnapshot> {
        if self.state.load(Ordering::Acquire) != LEASE_ACTIVE {
            return None;
        }

        let generation = self.generation.load(Ordering::Acquire);

        let snapshot = LeaseSlotSnapshot {
            generation,
            range: LeaseChunkRange {
                first: self.first_chunk.load(Ordering::Acquire),
                count: self.chunk_count.load(Ordering::Acquire),
            },
            access: self.access.load(Ordering::Acquire),
            dma_record: self.dma_record.load(Ordering::Acquire),
        };

        if self.state.load(Ordering::Acquire) != LEASE_ACTIVE
            || self.generation.load(Ordering::Acquire) != generation
        {
            return None;
        }

        Some(snapshot)
    }

    fn try_reserve(&self) -> Option<u32> {
        self.state
            .compare_exchange(
                LEASE_FREE,
                LEASE_RESERVED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()?;

        Some(self.generation.load(Ordering::Relaxed))
    }

    fn publish(&self, range: LeaseChunkRange, access: u8, dma_record: usize) {
        self.first_chunk.store(range.first, Ordering::Relaxed);
        self.chunk_count.store(range.count, Ordering::Relaxed);
        self.access.store(access, Ordering::Relaxed);
        self.dma_record.store(dma_record, Ordering::Relaxed);
        self.state.store(LEASE_ACTIVE, Ordering::Release);
    }

    fn cancel_reservation(&self) {
        self.state.store(LEASE_FREE, Ordering::Release);
    }

    fn begin_release(&self, generation: usize) -> Option<usize> {
        if self.state.load(Ordering::Acquire) != LEASE_ACTIVE
            || self.generation.load(Ordering::Acquire) as usize != generation
        {
            return None;
        }

        if self
            .state
            .compare_exchange(
                LEASE_ACTIVE,
                LEASE_RELEASING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return None;
        }

        Some(self.dma_record.load(Ordering::Acquire))
    }

    fn finish_release(&self) {
        let generation = self.generation.load(Ordering::Relaxed);
        self.generation
            .store(generation.wrapping_add(1), Ordering::Relaxed);
        self.state.store(LEASE_FREE, Ordering::Release);
    }
}

#[derive(Clone, Copy)]
pub(super) struct LeaseSlotSnapshot {
    pub(super) generation: u32,
    pub(super) range: LeaseChunkRange,
    pub(super) access: u8,
    pub(super) dma_record: usize,
}

#[derive(Clone, Copy)]
pub(super) struct LeaseSnapshot {
    pub(super) start: usize,
    pub(super) len: usize,
    pub(super) access: u8,
    pub(super) dma_record: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub(super) struct LeaseHandle {
    pub(super) index: usize,
    pub(super) generation: usize,
}

pub struct IoBufferStorage<T: ?Sized> {
    quarantined: AtomicBool,
    owner: T,
}

impl<T: ?Sized> IoBufferStorage<T> {
    pub fn quarantine(&self) {
        self.quarantined.store(true, Ordering::Release);
    }

    pub fn is_quarantined(&self) -> bool {
        self.quarantined.load(Ordering::Acquire)
    }
}

struct OwnedBytes(UnsafeCell<Box<[u8]>>);

unsafe impl Sync for OwnedBytes {}

pub struct IoBufferBacking<'data> {
    pub(super) storage: Option<Arc<IoBufferStorage<dyn Send + Sync>>>,
    pub(super) memory: BackingMemory<'data>,
    byte_len: usize,
    pub(super) extents: Vec<IoBufferExtent>,
    pub(super) frames: Vec<PhysicalFrameExtent>,
    leases: Box<[LeaseSlot]>,
    lease_alloc_hint: AtomicUsize,
    lease_scan_end: AtomicUsize,
    dma_records: Box<[DmaRecord]>,
    dma_alloc_cursor: AtomicUsize,
    persistent_dma_record: AtomicUsize,

    overlap: RadixMap,
    overlap_granularity: usize,
}

impl IoBufferBacking<'static> {
    pub fn from_bytes(
        bytes: Box<[u8]>,
        config: IoBufferBackingConfig,
    ) -> Result<Arc<Self>, IoBufferError> {
        let owner = Arc::try_new(IoBufferStorage {
            quarantined: AtomicBool::new(false),
            owner: OwnedBytes(UnsafeCell::new(bytes)),
        }).map_err(|_| IoBufferError::AllocationFailed)?;
        let bytes = unsafe { &mut *owner.owner.0.get() };
        Self::from_storage(bytes.as_mut_ptr() as usize, bytes.len(), None, owner, config)
    }

    pub unsafe fn from_mapping(
        mapping: Arc<KernelMapping>,
        offset: usize,
        len: usize,
        config: IoBufferBackingConfig,
    ) -> Result<Arc<Self>, IoBufferError> {
        if offset.checked_add(len).is_none_or(|end| end as u64 > mapping.size()) {
            return Err(IoBufferError::InvalidRange);
        }
        let address = mapping.address().as_u64() as usize + offset;
        let storage = Arc::try_new(IoBufferStorage {
            quarantined: AtomicBool::new(false),
            owner: mapping,
        }).map_err(|_| IoBufferError::AllocationFailed)?;
        Self::from_storage(address, len, None, storage, config)
    }

    pub unsafe fn from_pinned_mapping(
        mapping: KernelMapping,
        pin: impl Send + Sync + 'static,
        offset: usize,
        len: usize,
        writable: bool,
        config: IoBufferBackingConfig,
    ) -> Result<Arc<Self>, IoBufferError> {
        if offset.checked_add(len).is_none_or(|end| end as u64 > mapping.size()) {
            return Err(IoBufferError::InvalidRange);
        }
        let address = mapping.address().as_u64() as usize + offset;
        let storage = Arc::try_new(IoBufferStorage {
            quarantined: AtomicBool::new(false),
            owner: (mapping, pin),
        }).map_err(|_| IoBufferError::AllocationFailed)?;
        Self::from_storage(address, len, Some(writable), storage, config)
    }

    fn from_storage(
        ptr: usize,
        len: usize,
        pinned: Option<bool>,
        owner: Arc<IoBufferStorage<dyn Send + Sync>>,
        config: IoBufferBackingConfig,
    ) -> Result<Arc<Self>, IoBufferError> {
        let mut scratch = IoBufferBackingScratch::with_capacity(config)?;
        build_virtual_backing_from_iter(once((ptr, len)), &mut scratch.extents, &mut scratch.frames)?;
        let memory = match pinned {
            Some(writable) => BackingMemory::Pinned { writable },
            None => BackingMemory::SingleWrite { ptr, len, _data: PhantomData },
        };
        let backing = Self::finish_backing(memory, len, config, scratch, Some(owner))?;
        Arc::try_new(backing).map_err(|_| IoBufferError::AllocationFailed)
    }

    pub fn lease_to_device(
        self: &Arc<Self>,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'static, 'static, ToDevice>, IoBufferError> {
        self.ensure_virtual_backed()?;
        let lease = self.create_lease(offset, len, ACCESS_TO_DEVICE)?;
        Ok(IoBuffer::new_owned(self.clone(), lease, offset, len))
    }

    pub fn lease_from_device(
        self: &Arc<Self>,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'static, 'static, FromDevice>, IoBufferError> {
        self.ensure_writable_virtual_backed()?;
        let lease = self.create_lease(offset, len, ACCESS_FROM_DEVICE)?;
        Ok(IoBuffer::new_owned(self.clone(), lease, offset, len))
    }

    pub fn lease_bidirectional(
        self: &Arc<Self>,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'static, 'static, Bidirectional>, IoBufferError> {
        self.ensure_writable_virtual_backed()?;
        let lease = self.create_lease(offset, len, ACCESS_BIDIRECTIONAL)?;
        Ok(IoBuffer::new_owned(self.clone(), lease, offset, len))
    }
}

impl<'data> IoBufferBacking<'data> {
    pub fn new(
        desc: IoBufferBackingDesc<'data>,
        config: IoBufferBackingConfig,
    ) -> Result<Self, IoBufferError> {
        Self::from_scratch(desc, config, IoBufferBackingScratch::new())
    }
    pub fn ensure_available(&self) -> Result<(), IoBufferError> {
        if self.storage.as_ref().is_some_and(|storage| storage.is_quarantined()) {
            return Err(IoBufferError::DmaCleanupRetained);
        }
        Ok(())
    }

    pub fn attach_persistent_dma_mapping(
        &self,
        mapping: DmaMappedBuffer,
    ) -> Result<(), (IoBufferError, DmaMappedBuffer)> {
        if !matches!(mapping.layout(), IoBufferDmaMappingLayout::Contiguous { byte_len, .. } if byte_len == self.len()) {
            return Err((IoBufferError::InvalidRange, mapping));
        }
        let reserved = NO_DMA_RECORD - 1;
        if self.persistent_dma_record.compare_exchange(
            NO_DMA_RECORD, reserved, Ordering::AcqRel, Ordering::Acquire,
        ).is_err() {
            return Err((IoBufferError::AlreadyMapped, mapping));
        }
        let result = self.insert_dma_record(DmaRecordPayload {
            mapped_start: 0,
            mapped_len: self.len(),
            access: ACCESS_BIDIRECTIONAL,
            mapping,
        }, true);
        self.persistent_dma_record.store(
            result.as_ref().copied().unwrap_or(NO_DMA_RECORD), Ordering::Release,
        );
        result.map(|_| ())
    }

    #[inline(always)]
    pub fn from_scratch(
        desc: IoBufferBackingDesc<'data>,
        config: IoBufferBackingConfig,
        mut scratch: IoBufferBackingScratch,
    ) -> Result<Self, IoBufferError> {
        validate_overlap_granularity(config.overlap_granularity)?;
        scratch.ensure_capacity(config)?;

        let (memory, byte_len) =
            build_backing_into(desc, &mut scratch.extents, &mut scratch.frames)?;
        Self::finish_backing(memory, byte_len, config, scratch, None)
    }

    fn finish_backing(
        memory: BackingMemory<'data>,
        byte_len: usize,
        config: IoBufferBackingConfig,
        mut scratch: IoBufferBackingScratch,
        storage: Option<Arc<IoBufferStorage<dyn Send + Sync>>>,
    ) -> Result<Self, IoBufferError> {
        let overlap = match scratch.overlap.take() {
            Some(overlap)
                if overlap.len() == byte_len
                    && overlap.granularity() == config.overlap_granularity =>
            {
                overlap
            }
            _ => RadixMap::try_new(byte_len, config.overlap_granularity)
                .map_err(|error| map_radix_construction_error(error))?,
        };

        let IoBufferBackingScratch {
            extents,
            frames,
            leases,
            dma_records,
            overlap: _,
        } = scratch;

        let lease_scan_end = usize::from(!leases.is_empty());
        Ok(Self {
            storage,
            memory,
            byte_len,
            extents,
            frames,
            leases,
            lease_alloc_hint: AtomicUsize::new(0),
            lease_scan_end: AtomicUsize::new(lease_scan_end),
            dma_records: dma_records.into_boxed_slice(),
            dma_alloc_cursor: AtomicUsize::new(0),
            persistent_dma_record: AtomicUsize::new(NO_DMA_RECORD),
            overlap,
            overlap_granularity: config.overlap_granularity,
        })
    }

    #[inline(always)]
    pub fn into_scratch(mut self) -> Result<IoBufferBackingScratch, Self> {
        let scan_end = *self.lease_scan_end.get_mut();
        let (groups, remainder) = self.leases[..scan_end].as_chunks_mut::<8>();
        let occupied = groups.iter_mut().any(|slots| {
            slots
                .iter_mut()
                .fold(LEASE_FREE, |state, slot| state | *slot.state.get_mut())
                != LEASE_FREE
        }) || remainder
            .iter_mut()
            .any(|slot| *slot.state.get_mut() != LEASE_FREE);
        if occupied || self.dma_records.iter().any(DmaRecord::is_active) {
            return Err(self);
        }

        drop(self.storage.take());
        let this = ManuallyDrop::new(self);

        unsafe {
            let mut extents = read(&this.extents);
            let mut frames = read(&this.frames);
            let leases = read(&this.leases);
            let dma_records = read(&this.dma_records);
            let overlap = read(&this.overlap);

            extents.clear();
            frames.clear();

            let mut dma_records = dma_records.into_vec();
            for record in dma_records.iter_mut() {
                debug_assert!(!record.is_active());
                *record = DmaRecord::empty();
            }
            Ok(IoBufferBackingScratch {
                extents,
                frames,
                leases,
                dma_records,
                overlap: Some(overlap),
            })
        }
    }

    pub fn len(&self) -> usize {
        self.byte_len
    }

    pub fn is_empty(&self) -> bool {
        self.byte_len == 0
    }

    pub fn lease_capacity(&self) -> usize {
        self.leases.len()
    }

    pub fn active_lease_count(&self) -> usize {
        self.leases
            .iter()
            .filter(|slot| slot.state.load(Ordering::Acquire) == LEASE_ACTIVE)
            .count()
    }

    pub fn redescribe(&mut self, desc: IoBufferBackingDesc<'data>) -> Result<(), IoBufferError> {
        self.reject_active_leases()?;
        self.reject_active_dma_records()?;
        let old_byte_len = self.byte_len;

        drop(self.storage.take());
        self.memory = BackingMemory::None;
        self.byte_len = 0;
        self.extents.clear();
        self.frames.clear();

        let (memory, byte_len) = build_backing_into(desc, &mut self.extents, &mut self.frames)?;
        let overlap = if byte_len == old_byte_len {
            None
        } else {
            Some(
                RadixMap::try_new(byte_len, self.overlap_granularity)
                    .map_err(|error| map_radix_construction_error(error))?,
            )
        };

        self.memory = memory;
        self.byte_len = byte_len;
        if let Some(overlap) = overlap {
            self.overlap = overlap;
        }
        self.clear_dma_records();

        Ok(())
    }

    #[inline(always)]
    pub fn create_from_device<'backing>(
        &'backing self,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'backing, 'backing, FromDevice>, IoBufferError>
    where
        'data: 'backing,
    {
        self.ensure_writable_virtual_backed()?;
        let handle = self.create_lease(offset, len, ACCESS_FROM_DEVICE)?;
        Ok(IoBuffer::new(self, handle, offset, len))
    }

    #[inline(always)]
    pub fn create_to_device<'backing>(
        &'backing self,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'backing, 'backing, ToDevice>, IoBufferError>
    where
        'data: 'backing,
    {
        self.ensure_virtual_backed()?;
        let handle = self.create_lease(offset, len, ACCESS_TO_DEVICE)?;
        Ok(IoBuffer::new(self, handle, offset, len))
    }

    #[inline(always)]
    pub fn create_bidirectional<'backing>(
        &'backing self,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'backing, 'backing, Bidirectional>, IoBufferError>
    where
        'data: 'backing,
    {
        self.ensure_writable_virtual_backed()?;
        let handle = self.create_lease(offset, len, ACCESS_BIDIRECTIONAL)?;
        Ok(IoBuffer::new(self, handle, offset, len))
    }

    pub fn create_phys_to_device<'backing>(
        &'backing self,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'backing, 'backing, ToDevice>, IoBufferError>
    where
        'data: 'backing,
    {
        self.ensure_phys_backed()?;
        let handle = self.create_lease(offset, len, ACCESS_TO_DEVICE)?;
        Ok(IoBuffer::new(self, handle, offset, len))
    }

    pub fn create_phys_from_device<'backing>(
        &'backing self,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'backing, 'backing, FromDevice>, IoBufferError>
    where
        'data: 'backing,
    {
        self.ensure_phys_backed()?;
        if matches!(self.memory, BackingMemory::Pinned { writable: false }) {
            return Err(IoBufferError::InvalidBackingKind);
        }
        let handle = self.create_lease(offset, len, ACCESS_FROM_DEVICE)?;
        Ok(IoBuffer::new(self, handle, offset, len))
    }

    pub fn create_phys_bidirectional<'backing>(
        &'backing self,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'backing, 'backing, Bidirectional>, IoBufferError>
    where
        'data: 'backing,
    {
        self.ensure_phys_backed()?;
        if matches!(self.memory, BackingMemory::Pinned { writable: false }) {
            return Err(IoBufferError::InvalidBackingKind);
        }
        let handle = self.create_lease(offset, len, ACCESS_BIDIRECTIONAL)?;
        Ok(IoBuffer::new(self, handle, offset, len))
    }
    fn reserve_lease_slot(&self) -> Result<(usize, u32, &LeaseSlot), IoBufferError> {
        let capacity = self.leases.len();
        if capacity == 0 {
            return Err(IoBufferError::LeaseCapacityExceeded { capacity });
        }
        let start_index = self.lease_alloc_hint.load(Ordering::Relaxed);
        debug_assert!(start_index < capacity);
        let slot = &self.leases[start_index];
        if let Some(generation) = slot.try_reserve() {
            return Ok((start_index, generation, slot));
        }
        let mut index = start_index;
        for _ in 1..capacity {
            index += 1;
            if index == capacity {
                index = 0;
            }
            let slot = &self.leases[index];
            if let Some(generation) = slot.try_reserve() {
                self.lease_scan_end.fetch_max(index + 1, Ordering::Relaxed);
                return Ok((index, generation, slot));
            }
        }
        Err(IoBufferError::LeaseCapacityExceeded { capacity })
    }

    #[inline(always)]
    fn create_lease(
        &self,
        start: usize,
        len: usize,
        access: u8,
    ) -> Result<LeaseHandle, IoBufferError> {
        self.ensure_available()?;
        let range = self.lease_chunk_range(start, len)?;

        let (index, generation, slot) = self.reserve_lease_slot()?;

        if let Err(error) = self.overlap.try_claim_chunks(range.first, range.count) {
            slot.cancel_reservation();
            return Err(self.map_radix_error(error, range));
        }

        let dma_record = match self.try_retain_persistent_dma_record_for_range(start, len, access) {
            Ok(Some(record)) => record.into_lease(),
            Ok(None) => NO_DMA_RECORD,
            Err(error) => {
                unsafe { self.overlap.release_chunks(range.first, range.count) };
                slot.cancel_reservation();
                return Err(error);
            }
        };

        slot.publish(range, access, dma_record);
        Ok(LeaseHandle {
            index,
            generation: generation as usize,
        })
    }
    fn try_retain_persistent_dma_record_for_range(
        &self,
        start: usize,
        len: usize,
        access: u8,
    ) -> Result<Option<RetainedDmaRecord<'_>>, IoBufferError> {
        let index = self.persistent_dma_record.load(Ordering::Acquire);
        let Some(record) = self.dma_records.get(index) else { return Ok(None); };
        if !record.try_retain(true)? {
            return Ok(None);
        }
        let retained = RetainedDmaRecord { record, index };
        let payload = unsafe { record.payload() };
        let end = start.checked_add(len).ok_or(IoBufferError::LengthOverflow)?;
        let mapped_end = payload.mapped_start.checked_add(payload.mapped_len)
            .ok_or(IoBufferError::LengthOverflow)?;
        Ok((start >= payload.mapped_start && end <= mapped_end
            && dma_access_allows(payload.access, access)).then_some(retained))
    }

    fn persistent_dma_record_snapshot_for_range(
        &self,
        start: usize,
        len: usize,
        access: u8,
    ) -> Result<Option<(usize, usize, IoBufferDmaMappingLayout, DmaDeviceHandle)>, IoBufferError> {
        let Some(retained) = self.try_retain_persistent_dma_record_for_range(start, len, access)?
        else {
            return Ok(None);
        };
        Ok(Some(retained.snapshot()))
    }
    pub(super) fn dma_record_snapshot_for_lease(
        &self,
        snapshot: LeaseSnapshot,
    ) -> Result<Option<(usize, usize, IoBufferDmaMappingLayout, DmaDeviceHandle)>, IoBufferError> {
        if snapshot.dma_record != NO_DMA_RECORD {
            return self.dma_record_snapshot(snapshot.dma_record).map(Some);
        }

        self.persistent_dma_record_snapshot_for_range(snapshot.start, snapshot.len, snapshot.access)
    }
    #[inline(always)]
    pub(super) fn split_lease(
        &self,
        handle: LeaseHandle,
        mid: usize,
    ) -> Result<LeaseHandle, IoBufferError> {
        let parent = self
            .leases
            .get(handle.index)
            .ok_or(IoBufferError::InvalidLease)?;
        let snapshot = parent.snapshot().ok_or(IoBufferError::InvalidLease)?;
        if snapshot.generation as usize != handle.generation {
            return Err(IoBufferError::InvalidLease);
        }
        if mid & (self.overlap_granularity - 1) != 0 {
            return Err(IoBufferError::InvalidRange);
        }

        let shift = self.overlap_granularity.trailing_zeros();
        let left_count = mid >> shift;
        let range = snapshot.range;
        if left_count > range.count || mid > self.byte_len
            || range.first > (self.byte_len - mid) >> shift
        {
            return Err(IoBufferError::InvalidRange);
        }
        let right_range = LeaseChunkRange {
            first: range
                .first
                .checked_add(left_count)
                .ok_or(IoBufferError::LengthOverflow)?,
            count: range.count - left_count,
        };
        let (index, generation, slot) = self.reserve_lease_slot()?;
        if let Err(error) = unsafe {
            self.overlap
                .split_claim(range.first, range.count, left_count)
        } {
            slot.cancel_reservation();
            return Err(self.map_radix_error(error, range));
        }

        if snapshot.dma_record != NO_DMA_RECORD {
            match self.retain_dma_record(snapshot.dma_record) {
                Ok(retained) => {
                    retained.into_lease();
                }
                Err(error) => {
                    slot.cancel_reservation();
                    return Err(error);
                }
            }
        }

        slot.publish(right_range, snapshot.access, snapshot.dma_record);
        parent.chunk_count.store(left_count, Ordering::Release);
        Ok(LeaseHandle {
            index,
            generation: generation as usize,
        })
    }

    pub(super) fn release_lease(&self, handle: LeaseHandle) {
        let Some(slot) = self.leases.get(handle.index) else {
            return;
        };
        let Some(dma_record) = slot.begin_release(handle.generation) else {
            return;
        };
        if dma_record != NO_DMA_RECORD {
            let _ = self.release_dma_record(dma_record);
        }
        unsafe {
            self.overlap.release_chunks(
                slot.first_chunk.load(Ordering::Acquire),
                slot.chunk_count.load(Ordering::Acquire),
            )
        };
        slot.finish_release();
        self.lease_alloc_hint.store(handle.index, Ordering::Relaxed);
    }

    pub(super) fn lease_snapshot(
        &self,
        handle: LeaseHandle,
    ) -> Result<LeaseSnapshot, IoBufferError> {
        let slot = self
            .leases
            .get(handle.index)
            .ok_or(IoBufferError::InvalidLease)?;
        validate_snapshot(slot, handle, self.overlap_granularity, self.byte_len)
    }

    pub(super) fn replace_dma_record(
        &self,
        handle: LeaseHandle,
        record: Option<&RetainedDmaRecord<'_>>,
    ) -> Result<(), IoBufferError> {
        let slot = &self.leases[handle.index];
        let index = record.map_or(NO_DMA_RECORD, |record| record.index);
        let old = slot.dma_record.swap(index, Ordering::AcqRel);
        if old != NO_DMA_RECORD {
            if let Err(err) = self.release_dma_record(old) {
                slot.dma_record.store(NO_DMA_RECORD, Ordering::Release);
                return Err(err);
            }
        }
        Ok(())
    }

    pub(super) fn allocate_dma_record(
        &self,
        mapped_start: usize,
        mapped_len: usize,
        mapping: DmaMappedBuffer,
    ) -> Result<RetainedDmaRecord<'_>, (IoBufferError, DmaMappedBuffer)> {
        let payload = DmaRecordPayload {
            mapped_start,
            mapped_len,
            access: ACCESS_BIDIRECTIONAL,
            mapping,
        };
        let index = self.insert_dma_record(payload, false)?;
        Ok(RetainedDmaRecord {
            record: &self.dma_records[index],
            index,
        })
    }

    fn insert_dma_record(
        &self,
        mut payload: DmaRecordPayload,
        persistent: bool,
    ) -> Result<usize, (IoBufferError, DmaMappedBuffer)> {
        if let Err(err) = self.ensure_available().and_then(|_| validate_dma_mapping_layout(&payload.mapping.layout())) {
            return Err((err, payload.mapping));
        }
        let capacity = self.dma_records.len();
        let start = self.dma_alloc_cursor.fetch_add(1, Ordering::Relaxed);
        for offset in 0..capacity {
            let index = start.wrapping_add(offset) % capacity;
            match self.dma_records[index].try_initialize(persistent, payload) {
                Ok(()) => return Ok(index),
                Err(returned) => payload = returned,
            }
        }
        Err((IoBufferError::DmaRecordCapacityExceeded { capacity }, payload.mapping))
    }

    pub(super) fn retain_dma_record(
        &self,
        index: usize,
    ) -> Result<RetainedDmaRecord<'_>, IoBufferError> {
        let record = self
            .dma_records
            .get(index)
            .ok_or(IoBufferError::InvalidLease)?;
        if !record.try_retain(false)? {
            return Err(IoBufferError::InvalidLease);
        }
        Ok(RetainedDmaRecord { record, index })
    }

    pub(super) fn release_dma_record(&self, index: usize) -> Result<(), IoBufferError> {
        let record = self.dma_records.get(index).ok_or(IoBufferError::InvalidLease)?;
        if let Some(mapping) = record.release() {
            mapping.unmap().map_err(|_| IoBufferError::DmaCleanupRetained)?;
        }
        Ok(())
    }

    pub(super) fn dma_record_snapshot(
        &self,
        index: usize,
    ) -> Result<(usize, usize, IoBufferDmaMappingLayout, DmaDeviceHandle), IoBufferError> {
        Ok(self.retain_dma_record(index)?.snapshot())
    }

    fn reject_active_leases(&self) -> Result<(), IoBufferError> {
        if self.active_lease_count() == 0 {
            Ok(())
        } else {
            Err(IoBufferError::ActiveLeases)
        }
    }

    fn reject_active_dma_records(&self) -> Result<(), IoBufferError> {
        if self.dma_records.iter().any(DmaRecord::is_active) {
            Err(IoBufferError::ActiveLeases)
        } else {
            Ok(())
        }
    }

    fn clear_dma_records(&mut self) {
        for record in self.dma_records.iter_mut() {
            debug_assert!(!record.is_active());
            *record = DmaRecord::empty();
        }
        self.persistent_dma_record.store(NO_DMA_RECORD, Ordering::Relaxed);
    }

    fn ensure_virtual_backed(&self) -> Result<(), IoBufferError> {
        match self.memory {
            BackingMemory::None => Err(IoBufferError::InvalidBackingKind),
            _ => Ok(()),
        }
    }

    fn ensure_writable_virtual_backed(&self) -> Result<(), IoBufferError> {
        match self.memory {
            BackingMemory::SingleWrite { .. } | BackingMemory::SegmentedWrite(_) | BackingMemory::Pinned { writable: true } => Ok(()),
            _ => Err(IoBufferError::InvalidBackingKind),
        }
    }

    fn ensure_phys_backed(&self) -> Result<(), IoBufferError> {
        if self.frames.is_empty() && self.byte_len != 0 {
            Err(IoBufferError::InvalidBackingKind)
        } else {
            Ok(())
        }
    }

    fn validate_range(&self, start: usize, len: usize) -> Result<(), IoBufferError> {
        let end = start
            .checked_add(len)
            .ok_or(IoBufferError::LengthOverflow)?;
        if end > self.byte_len {
            Err(IoBufferError::InvalidRange)
        } else {
            Ok(())
        }
    }

    fn lease_chunk_range(
        &self,
        start: usize,
        len: usize,
    ) -> Result<LeaseChunkRange, IoBufferError> {
        self.validate_range(start, len)?;
        let end = start
            .checked_add(len)
            .ok_or(IoBufferError::LengthOverflow)?;
        let mask = self.overlap_granularity - 1;
        let shift = self.overlap_granularity.trailing_zeros();
        if start & mask != 0 || (len & mask != 0 && end != self.byte_len) {
            return Err(IoBufferError::InvalidRange);
        }
        let count = if len == 0 {
            0
        } else {
            len.checked_add(mask).ok_or(IoBufferError::LengthOverflow)? >> shift
        };
        Ok(LeaseChunkRange {
            first: start >> shift,
            count,
        })
    }

    fn map_radix_error(&self, error: RadixMapError, range: LeaseChunkRange) -> IoBufferError {
        match error {
            RadixMapError::Conflict => {
                let start = range
                    .first
                    .checked_mul(self.overlap_granularity)
                    .unwrap_or(usize::MAX);
                let len = range
                    .count
                    .checked_mul(self.overlap_granularity)
                    .unwrap_or(usize::MAX);
                IoBufferError::LeaseConflict { start, len }
            }
            RadixMapError::AllocationFailed => IoBufferError::AllocationFailed,
            RadixMapError::LengthOverflow => IoBufferError::LengthOverflow,
            RadixMapError::InvalidGranularity => IoBufferError::InvalidOverlapGranularity,
            RadixMapError::InvalidRange => IoBufferError::InvalidRange,
        }
    }
}

fn validate_overlap_granularity(granularity: usize) -> Result<(), IoBufferError> {
    if granularity == 0 || !granularity.is_power_of_two() {
        Err(IoBufferError::InvalidOverlapGranularity)
    } else {
        Ok(())
    }
}

fn map_radix_construction_error(error: RadixMapError) -> IoBufferError {
    match error {
        RadixMapError::AllocationFailed => IoBufferError::AllocationFailed,
        RadixMapError::LengthOverflow => IoBufferError::LengthOverflow,
        RadixMapError::InvalidGranularity => IoBufferError::InvalidOverlapGranularity,
        RadixMapError::InvalidRange | RadixMapError::Conflict => IoBufferError::InvalidRange,
    }
}
impl<'data> Drop for IoBufferBacking<'data> {
    fn drop(&mut self) {
        for record in self.dma_records.iter_mut() {
            if let Some(ctx) = record.take_exclusive() {
                let _ = ctx.unmap();
            }
        }
    }
}
fn dma_access_allows(mapped: u8, requested: u8) -> bool {
    mapped == ACCESS_BIDIRECTIONAL || mapped == requested
}
