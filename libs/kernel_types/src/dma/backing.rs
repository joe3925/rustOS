use super::construction::{build_backing_into, build_virtual_backing_from_iter, validate_dma_mapping_layout};
use super::descriptors::{DmaRecord, DmaRecordPayload};
use super::*;
use crate::memory::KernelMapping;
use crate::radix_map::{RadixMap, RadixMapError};
use core::hint::cold_path;
use core::iter::once;
use core::mem::forget;
use core::ops::Deref;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU64, fence};
use ptr::read;

const PRIMARY_START_BITS: u32 = 16;
const PRIMARY_START: u64 = (1 << PRIMARY_START_BITS) - 1;
const PRIMARY_RANGE: u64 = (1 << (PRIMARY_START_BITS + 16)) - 1;
const SHARED_LEASE: u64 = 1 << 32;
const LEASES_CLOSED: u64 = 1 << 63;
const OWNER_DROPPED: u64 = 1 << 62;
const SHARED_COUNT: u64 = !(PRIMARY_RANGE | LEASES_CLOSED | OWNER_DROPPED);
const INLINE_LEASE: u64 = 1 << 63;
const NO_DMA_RECORD: usize = usize::MAX;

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
struct LeaseChunkRange {
    first: usize,
    count: usize,
}

impl LeaseChunkRange {
    fn checked(
        start: usize,
        len: usize,
        byte_len: usize,
        granularity: usize,
    ) -> Result<LeaseChunkRange, IoBufferError> {
        let end = start
            .checked_add(len)
            .ok_or(IoBufferError::LengthOverflow)?;
        let mask = granularity - 1;
        let shift = granularity.trailing_zeros();
        if end > byte_len || start & mask != 0 || (len & mask != 0 && end != byte_len) {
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
}

#[derive(Clone, Copy)]
pub(super) enum BackingMemory<'data> {
    Pinned { ptr: usize, writable: bool },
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
    lease_capacity: usize,
    dma_records: Vec<DmaRecord>,
    overlap: Option<RadixMap>,
}

impl Default for IoBufferBackingScratch {
    fn default() -> Self {
        Self {
            extents: Vec::new(),
            frames: Vec::new(),
            lease_capacity: 0,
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

        for record in self.dma_records.iter_mut() {
            *record = DmaRecord::empty();
        }
    }

    pub fn ensure_capacity(&mut self, config: IoBufferBackingConfig) -> Result<(), IoBufferError> {
        validate_overlap_granularity(config.overlap_granularity)?;
        if config.lease_capacity > (SHARED_COUNT / SHARED_LEASE) as usize {
            return Err(IoBufferError::AllocationFailed);
        }
        self.lease_capacity = self.lease_capacity.max(config.lease_capacity);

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

#[repr(C)]
pub(super) struct LeaseHandle {
    range: u64,
    dma_record: usize,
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
    lease_capacity: u32,
    prefer_inline: AtomicBool,
    lease_state: AtomicU64,
    dma_records: Box<[DmaRecord]>,
    dma_alloc_cursor: AtomicUsize,
    persistent_dma_record: AtomicUsize,

    overlap: RadixMap,
    overlap_granularity: usize,
}

#[repr(transparent)]
#[derive(Clone, Copy)]
pub(super) struct BackingPtr(NonNull<IoBufferBacking<'static>>);

unsafe impl Send for BackingPtr {}
unsafe impl Sync for BackingPtr {}

impl Deref for BackingPtr {
    type Target = IoBufferBacking<'static>;

    fn deref(&self) -> &Self::Target {
        unsafe { self.0.as_ref() }
    }
}

impl BackingPtr {
    unsafe fn reclaim(self) {
        fence(Ordering::Acquire);
        unsafe { drop(Box::from_raw(self.0.as_ptr())) };
    }

    #[inline]
    pub(super) unsafe fn release(self, lease: &LeaseHandle, offset: usize) {
        if IoBufferBacking::release_lease(self, lease, offset) {
            cold_path();
            unsafe { self.reclaim() };
        }
    }
}

pub struct OwnedIoBufferBacking(BackingPtr);

impl Deref for OwnedIoBufferBacking {
    type Target = IoBufferBacking<'static>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for OwnedIoBufferBacking {
    fn drop(&mut self) {
        let old = self.lease_state.fetch_or(OWNER_DROPPED | LEASES_CLOSED, Ordering::Release);
        if old & (PRIMARY_RANGE | SHARED_COUNT) == 0 {
            unsafe { self.0.reclaim() };
        }
    }
}

impl IoBufferBacking<'static> {
    pub fn from_bytes(
        bytes: Box<[u8]>,
        config: IoBufferBackingConfig,
    ) -> Result<OwnedIoBufferBacking, IoBufferError> {
        let owner = Arc::try_new(IoBufferStorage {
            quarantined: AtomicBool::new(false),
            owner: OwnedBytes(UnsafeCell::new(bytes)),
        }).map_err(|_| IoBufferError::AllocationFailed)?;
        let bytes = unsafe { &mut *owner.owner.0.get() };
        Self::from_storage(bytes.as_mut_ptr() as usize, bytes.len(), None, owner, config).and_then(OwnedIoBufferBacking::new)
    }

    pub unsafe fn from_mapping(
        mapping: Arc<KernelMapping>,
        offset: usize,
        len: usize,
        config: IoBufferBackingConfig,
    ) -> Result<OwnedIoBufferBacking, IoBufferError> {
        if offset.checked_add(len).is_none_or(|end| end as u64 > mapping.size()) {
            return Err(IoBufferError::InvalidRange);
        }
        let address = mapping.address().as_u64() as usize + offset;
        let storage = Arc::try_new(IoBufferStorage {
            quarantined: AtomicBool::new(false),
            owner: mapping,
        }).map_err(|_| IoBufferError::AllocationFailed)?;
        Self::from_storage(address, len, None, storage, config).and_then(OwnedIoBufferBacking::new)
    }

    pub unsafe fn from_pinned_mapping(
        mapping: KernelMapping,
        pin: impl Send + Sync + 'static,
        offset: usize,
        len: usize,
        writable: bool,
        config: IoBufferBackingConfig,
    ) -> Result<OwnedIoBufferBacking, IoBufferError> {
        if offset.checked_add(len).is_none_or(|end| end as u64 > mapping.size()) {
            return Err(IoBufferError::InvalidRange);
        }
        let address = mapping.address().as_u64() as usize + offset;
        let storage = Arc::try_new(IoBufferStorage {
            quarantined: AtomicBool::new(false),
            owner: (mapping, pin),
        }).map_err(|_| IoBufferError::AllocationFailed)?;
        let mut backing = Self::from_storage(address, len, Some(writable), storage, config)?;
        if len <= u32::MAX as usize
            && let [extent] = backing.extents.as_mut_slice()
        {
            let frames = &mut backing.frames;
            let mut count = 0usize;
            for index in 0..frames.len() {
                let mut frame = frames[index];
                while count != 0 {
                    let left = frames[count - 1];
                    if left.byte_len != frame.byte_len
                        || left.phys_addr & left.byte_len != 0
                        || left.cpu_addr.as_u64() == 0
                        || left.phys_addr.checked_add(left.byte_len) != Some(frame.phys_addr)
                        || left.cpu_addr.as_u64().checked_add(left.byte_len) != Some(frame.cpu_addr.as_u64())
                    {
                        break;
                    }
                    frame = left;
                    frame.byte_len *= 2;
                    count -= 1;
                }
                frames[count] = frame;
                count += 1;
            }
            frames.truncate(count);
            extent.frame_count = count;
        }
        OwnedIoBufferBacking::new(backing)
    }

    fn from_storage(
        ptr: usize,
        len: usize,
        pinned: Option<bool>,
        owner: Arc<IoBufferStorage<dyn Send + Sync>>,
        config: IoBufferBackingConfig,
    ) -> Result<Self, IoBufferError> {
        let mut scratch = IoBufferBackingScratch::with_capacity(config)?;
        build_virtual_backing_from_iter(once((ptr, len)), &mut scratch.extents, &mut scratch.frames)?;
        let memory = match pinned {
            Some(writable) => BackingMemory::Pinned { ptr, writable },
            None => BackingMemory::SingleWrite { ptr, len, _data: PhantomData },
        };
        Self::finish_backing(memory, len, config, scratch, Some(owner))
    }
}

impl OwnedIoBufferBacking {
    fn new(backing: IoBufferBacking<'static>) -> Result<Self, IoBufferError> {
        let backing = Box::try_new(backing).map_err(|_| IoBufferError::AllocationFailed)?;
        Ok(Self(BackingPtr(NonNull::from(Box::leak(backing)))))
    }

    #[inline(always)]
    pub fn lease<A: IoBufferAccess>(
        &self,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'static, 'static, A>, IoBufferError> {
        match A::DIRECTION {
            DmaDirection::ToDevice => self.ensure_virtual_backed()?,
            DmaDirection::FromDevice | DmaDirection::Bidirectional => self.ensure_writable_virtual_backed()?,
        }
        let lease = self.create_lease(offset, len)?;
        Ok(IoBuffer::new_owned(self.0, lease, offset, len))
    }

    pub fn lease_to_device(
        &self,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'static, 'static, ToDevice>, IoBufferError> {
        self.lease(offset, len)
    }

    pub fn lease_from_device(
        &self,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'static, 'static, FromDevice>, IoBufferError> {
        self.lease(offset, len)
    }

    pub fn lease_bidirectional(
        &self,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'static, 'static, Bidirectional>, IoBufferError> {
        self.lease(offset, len)
    }
}

impl<'data> IoBufferBacking<'data> {
    pub fn new(
        desc: IoBufferBackingDesc<'data>,
        config: IoBufferBackingConfig,
    ) -> Result<Self, IoBufferError> {
        Self::from_scratch(desc, config, IoBufferBackingScratch::new())
    }

    #[inline]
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
            mapping,
        });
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
            lease_capacity,
            dma_records,
            overlap: _,
        } = scratch;

        Ok(Self {
            storage,
            memory,
            byte_len,
            extents,
            frames,
            lease_capacity: lease_capacity as u32,
            prefer_inline: AtomicBool::new(lease_capacity != 0),
            lease_state: AtomicU64::new(0),
            dma_records: dma_records.into_boxed_slice(),
            dma_alloc_cursor: AtomicUsize::new(0),
            persistent_dma_record: AtomicUsize::new(NO_DMA_RECORD),
            overlap,
            overlap_granularity: config.overlap_granularity,
        })
    }

    #[inline(always)]
    pub fn into_scratch(mut self) -> Result<IoBufferBackingScratch, Self> {
        if *self.lease_state.get_mut() & !LEASES_CLOSED != 0 || self.dma_records.iter().any(DmaRecord::is_active) {
            return Err(self);
        }

        drop(self.storage.take());
        let this = ManuallyDrop::new(self);

        unsafe {
            let mut extents = read(&this.extents);
            let mut frames = read(&this.frames);
            let lease_capacity = this.lease_capacity as usize;
            let dma_records = read(&this.dma_records);
            let overlap = read(&this.overlap);

            extents.clear();
            frames.clear();

            Ok(IoBufferBackingScratch {
                extents,
                frames,
                lease_capacity,
                dma_records: dma_records.into_vec(),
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
        self.lease_capacity as usize
    }

    pub fn active_lease_count(&self) -> usize {
        let state = self.lease_state.load(Ordering::Acquire);
        ((state & SHARED_COUNT) / SHARED_LEASE) as usize + usize::from(state & PRIMARY_RANGE != 0)
    }

    pub fn close_leases(&self) {
        self.lease_state.fetch_or(LEASES_CLOSED, Ordering::AcqRel);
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
        let handle = self.create_lease(offset, len)?;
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
        let handle = self.create_lease(offset, len)?;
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
        let handle = self.create_lease(offset, len)?;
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
        let handle = self.create_lease(offset, len)?;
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
        if matches!(self.memory, BackingMemory::Pinned { writable: false, .. }) {
            return Err(IoBufferError::InvalidBackingKind);
        }
        let handle = self.create_lease(offset, len)?;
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
        if matches!(self.memory, BackingMemory::Pinned { writable: false, .. }) {
            return Err(IoBufferError::InvalidBackingKind);
        }
        let handle = self.create_lease(offset, len)?;
        Ok(IoBuffer::new(self, handle, offset, len))
    }

    #[inline(always)]
    fn create_lease(&self, start: usize, len: usize) -> Result<LeaseHandle, IoBufferError> {
        self.ensure_available()?;
        let range = LeaseChunkRange::checked(start, len, self.byte_len, self.overlap_granularity)?;
        let state = 'shared: {
            if range.count == 0 || (range.first | range.count) > u16::MAX as usize {
                break 'shared self.lease_state.load(Ordering::Acquire);
            }
            if !self.prefer_inline.load(Ordering::Relaxed) {
                cold_path();
                let state = self.lease_state.load(Ordering::Acquire);
                if state != 0 || self.lease_capacity == 0 {
                    break 'shared state;
                }
                self.prefer_inline.store(true, Ordering::Relaxed);
            }
            let primary = (range.count as u64) << PRIMARY_START_BITS | range.first as u64;
            match self.lease_state.compare_exchange(0, primary, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(LeaseHandle { range: INLINE_LEASE | primary, dma_record: NO_DMA_RECORD }),
                Err(state) => {
                    self.prefer_inline.store(false, Ordering::Relaxed);
                    state
                }
            }
        };

        cold_path();
        if range.count as u64 >= INLINE_LEASE {
            return Err(IoBufferError::LengthOverflow);
        }
        self.reserve_shared(state, Some(range))?;
        self.claim_chunks(range)?;
        Ok(LeaseHandle { range: range.count as u64, dma_record: NO_DMA_RECORD })
    }

    #[inline(never)]
    fn claim_chunks(&self, range: LeaseChunkRange) -> Result<(), IoBufferError> {
        self.overlap.try_claim_chunks(range.first, range.count).map_err(|error| {
            self.lease_state.fetch_sub(SHARED_LEASE, Ordering::Release);
            self.map_radix_error(error, range)
        })
    }

    #[inline(never)]
    fn release_chunks(&self, first: usize, count: usize) {
        unsafe { self.overlap.release_chunks(first, count) };
    }

    #[inline]
    fn reserve_shared(&self, mut state: u64, request: Option<LeaseChunkRange>) -> Result<(), IoBufferError> {
        loop {
            if let Some(range) = request {
                if state & LEASES_CLOSED != 0 {
                    return Err(IoBufferError::InvalidLease);
                }
                let first = (state & PRIMARY_START) as usize;
                let count = (state >> PRIMARY_START_BITS) as u16 as usize;
                if count != 0 && range.count != 0 && range.first < first + count && first < range.first + range.count {
                    return Err(self.map_radix_error(RadixMapError::Conflict, range));
                }
            }
            let active = (state & SHARED_COUNT) / SHARED_LEASE + u64::from(state & PRIMARY_RANGE != 0);
            if active >= self.lease_capacity as u64 {
                return Err(IoBufferError::LeaseCapacityExceeded { capacity: self.lease_capacity() });
            }
            match self.lease_state.compare_exchange_weak(
                state, state + SHARED_LEASE, Ordering::AcqRel, Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(current) => state = current,
            }
        }
    }

    #[inline(always)]
    pub(super) fn split_lease(
        &self,
        lease: &LeaseHandle,
        offset: usize,
        mid: usize,
    ) -> Result<(LeaseHandle, LeaseHandle), IoBufferError> {
        if mid & (self.overlap_granularity - 1) != 0 {
            return Err(IoBufferError::InvalidRange);
        }
        let shift = self.overlap_granularity.trailing_zeros();
        let first = offset >> shift;
        let left = mid >> shift;
        let primary = if lease.range & INLINE_LEASE != 0 { lease.range & PRIMARY_RANGE } else { 0 };
        let count = if primary != 0 { (primary >> PRIMARY_START_BITS) as usize } else { lease.range as usize };
        let range = LeaseChunkRange { first, count };
        let dma = if lease.dma_record != NO_DMA_RECORD {
            Some(self.retain_dma_record(lease.dma_record)?)
        } else {
            None
        };
        self.reserve_shared(self.lease_state.load(Ordering::Acquire), None)?;
        if primary != 0 {
            self.claim_chunks(range)?;
        }
        if let Err(error) = unsafe { self.overlap.split_claim(first, count, left) } {
            if primary != 0 {
                self.release_chunks(first, count);
            }
            self.lease_state.fetch_sub(SHARED_LEASE, Ordering::Release);
            return Err(self.map_radix_error(error, range));
        }
        if primary != 0 {
            self.lease_state.fetch_add(SHARED_LEASE - primary, Ordering::AcqRel);
        }
        Ok((
            LeaseHandle { range: left as u64, dma_record: lease.dma_record },
            LeaseHandle { range: (count - left) as u64, dma_record: dma.map_or(NO_DMA_RECORD, RetainedDmaRecord::into_lease) },
        ))
    }

    #[inline(never)]
    pub(super) fn release_lease(backing: impl Deref<Target = Self>, lease: &LeaseHandle, offset: usize) -> bool {
        if lease.dma_record != NO_DMA_RECORD {
            cold_path();
            let _ = backing.release_dma_record(lease.dma_record);
        }
        let released = if lease.range & INLINE_LEASE != 0 {
            lease.range & PRIMARY_RANGE
        } else {
            let first = offset >> backing.overlap_granularity.trailing_zeros();
            backing.release_chunks(first, lease.range as usize);
            SHARED_LEASE
        };
        let old = backing.lease_state.fetch_sub(released, Ordering::Release);
        old == (OWNER_DROPPED | LEASES_CLOSED | released)
    }

    pub(super) fn dma_record_snapshot_for_lease(
        &self,
        lease: &LeaseHandle,
    ) -> Result<Option<(usize, usize, IoBufferDmaMappingLayout, DmaDeviceHandle)>, IoBufferError> {
        let index = if lease.dma_record == NO_DMA_RECORD {
            self.persistent_dma_record.load(Ordering::Acquire)
        } else {
            lease.dma_record
        };
        if index >= self.dma_records.len() {
            return Ok(None);
        }
        self.dma_record_snapshot(index).map(Some)
    }

    pub(super) fn replace_dma_record(
        &self,
        lease: &mut LeaseHandle,
        record: Option<&RetainedDmaRecord<'_>>,
    ) -> Result<(), IoBufferError> {
        if lease.dma_record != NO_DMA_RECORD {
            let old = lease.dma_record;
            lease.dma_record = NO_DMA_RECORD;
            self.release_dma_record(old)?;
        }
        lease.dma_record = record.map_or(NO_DMA_RECORD, |record| record.index);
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
            mapping,
        };
        let index = self.insert_dma_record(payload)?;
        Ok(RetainedDmaRecord {
            record: &self.dma_records[index],
            index,
        })
    }

    fn insert_dma_record(
        &self,
        mut payload: DmaRecordPayload,
    ) -> Result<usize, (IoBufferError, DmaMappedBuffer)> {
        if let Err(err) = self.ensure_available().and_then(|_| validate_dma_mapping_layout(&payload.mapping.layout())) {
            return Err((err, payload.mapping));
        }
        let capacity = self.dma_records.len();
        let start = self.dma_alloc_cursor.fetch_add(1, Ordering::Relaxed);
        for offset in 0..capacity {
            let index = start.wrapping_add(offset) % capacity;
            match self.dma_records[index].try_initialize(payload) {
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
        if !record.try_retain()? {
            return Err(IoBufferError::InvalidLease);
        }
        Ok(RetainedDmaRecord { record, index })
    }

    #[inline(never)]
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

    #[inline]
    fn ensure_virtual_backed(&self) -> Result<(), IoBufferError> {
        match self.memory {
            BackingMemory::None => Err(IoBufferError::InvalidBackingKind),
            _ => Ok(()),
        }
    }

    #[inline]
    fn ensure_writable_virtual_backed(&self) -> Result<(), IoBufferError> {
        match self.memory {
            BackingMemory::SingleWrite { .. } | BackingMemory::SegmentedWrite(_) | BackingMemory::Pinned { writable: true, .. } => Ok(()),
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
